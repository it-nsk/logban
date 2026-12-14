package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/reader"
	"golang.org/x/sys/unix"
)

type discoveredLog struct {
	Format    string `json:"format"`
	LogFormat string `json:"log_format,omitempty"`
}

type checkedLogSource struct {
	Path    string   `json:"path,omitempty"`
	Domains []string `json:"domains,omitempty"`
	discoveredLog
}

type logSample struct {
	lines   int
	matched int
	hasSSH  bool
}

func logSourcesCommand(args []string, input io.Reader, out, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("log-sources", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	checkUser := flags.String("check-user", "logban", "require this account for the file access checks")
	generateConfig := flags.Bool("generate-config", false, "emit a complete configuration (observe by default)")
	starterAction := flags.String("starter-action", config.RuleActionDryRun, "action for newly generated rules (dry_run, nftables, iptables)")
	skipInvalid := flags.Bool("skip-invalid", false, "skip invalid sources and paths hidden by the systemd service")
	allowEmpty := flags.Bool("allow-empty", false, "start idle when automatic discovery finds no sources")
	discoverSSH := flags.Bool("discover-ssh", false, "look for a readable system SSH log")
	sshLogFile := flags.String("ssh-log-file", "", "use this SSH syslog file instead of the standard paths")
	databasePath := flags.String("database-path", "", "override the SQLite path in the generated config")
	flags.Usage = func() {
		fmt.Fprintln(diagnostics, "Usage: logban log-sources [OPTIONS] < domains-with-logs.json")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("log-sources reads the discovery JSON from standard input")
	}
	if *starterAction != config.RuleActionDryRun && (!*generateConfig || (*starterAction != config.RuleActionNFTables && *starterAction != config.RuleActionIPTables)) {
		return errors.New("--starter-action requires --generate-config and dry_run, nftables or iptables")
	}
	if *allowEmpty && (!*generateConfig || !*discoverSSH || *sshLogFile != "") {
		return errors.New("--allow-empty requires --generate-config --discover-ssh without --ssh-log-file")
	}
	if *databasePath != "" && (!*generateConfig || !filepath.IsAbs(*databasePath)) {
		return errors.New("--database-path requires --generate-config and an absolute path")
	}
	if *sshLogFile != "" && !filepath.IsAbs(*sshLogFile) {
		return errors.New("--ssh-log-file requires an absolute path")
	}
	account, err := user.Lookup(*checkUser)
	if err != nil {
		return fmt.Errorf("look up check user %q: %w", *checkUser, err)
	}
	if account.Uid != strconv.Itoa(os.Geteuid()) {
		return fmt.Errorf("run log-sources as %q to check that account's file access", *checkUser)
	}

	var inventory struct {
		LogSources       map[string]discoveredLog `json:"log_sources"`
		DomainAccessLogs map[string][]string      `json:"domain_access_logs"`
	}
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(&inventory); err != nil {
		return fmt.Errorf("read discovery JSON: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("expected a single discovery JSON document")
	}
	if len(inventory.LogSources) == 0 && !*discoverSSH && *sshLogFile == "" {
		return errors.New("discovery JSON has no log sources")
	}

	byPath := make(map[string]discoveredLog, len(inventory.LogSources))
	for path, source := range inventory.LogSources {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("log path must be absolute: %q", path)
		}
		cleanPath := filepath.Clean(path)
		if previous, exists := byPath[cleanPath]; exists && previous != source {
			return fmt.Errorf("conflicting formats for %q", cleanPath)
		}
		byPath[cleanPath] = source
	}
	paths := make([]string, 0, len(byPath))
	for path := range byPath {
		paths = append(paths, path)
	}
	slices.Sort(paths)

	checkedPaths := make([]string, 0, len(paths))
	var failures []error
	for _, path := range paths {
		source := byPath[path]
		sample, err := checkLogSource(path, source, *generateConfig || *skipInvalid)
		if err != nil {
			if *skipInvalid {
				fmt.Fprintf(diagnostics, "Skipped %s: %v\n", path, err)
			} else {
				failures = append(failures, fmt.Errorf("%s: %w", path, err))
			}
			continue
		}
		switch {
		case sample.lines == 0:
			fmt.Fprintf(diagnostics, "%s: readable, directory watch works, format accepted, no log lines to verify\n", path)
		case sample.matched == 0:
			fmt.Fprintf(diagnostics, "%s: readable, directory watch works, no supported events in %d sample lines\n", path, sample.lines)
		default:
			fmt.Fprintf(diagnostics, "%s: readable, directory watch works, %d/%d sample lines parsed\n", path, sample.matched, sample.lines)
		}
		checkedPaths = append(checkedPaths, path)
	}
	if len(failures) != 0 {
		return errors.Join(failures...)
	}
	// An explicit path overrides discovery. Only one transport may feed SSH rules.
	journal := *discoverSSH && *sshLogFile == "" && exec.Command("systemctl", "is-active", "--quiet", "ssh.service", "sshd.service", "ssh.socket", "sshd.socket").Run() == nil && reader.CheckJournal() == nil
	if journal {
		fmt.Fprintln(diagnostics, "      [OK] SSH via systemd journal (journald)")
	} else if *discoverSSH || *sshLogFile != "" {
		sshSource := discoveredLog{Format: parser.FormatSyslogSSHD}
		candidates := []string{"/var/log/auth.log", "/var/log/secure"}
		if *sshLogFile != "" {
			candidates = []string{filepath.Clean(*sshLogFile)}
		}
		var selectedPath string
		var selectedSample logSample
		for _, path := range candidates {
			sample, err := checkLogSource(path, sshSource, *generateConfig || *skipInvalid)
			if existing, exists := byPath[path]; exists && existing != sshSource {
				err = errors.New("already configured with a different format")
			}
			if err != nil {
				if *sshLogFile != "" {
					return fmt.Errorf("SSH log %s: %w", path, err)
				}
				if !errors.Is(err, os.ErrNotExist) {
					fmt.Fprintf(diagnostics, "      [SKIP] SSH %s: %v\n", path, err)
					if errors.Is(err, os.ErrPermission) {
						fmt.Fprintf(diagnostics, "             Grant %s read access to the file and read/search access to its directory. Keep access after rotation.\n", *checkUser)
					}
				}
				continue
			}
			if selectedPath == "" || sample.hasSSH {
				selectedPath, selectedSample = path, sample
			}
			if sample.hasSSH {
				break
			}
		}
		if selectedPath == "" {
			fmt.Fprintln(diagnostics, "      [SKIP] SSH rule: no usable /var/log/auth.log or /var/log/secure.")
			fmt.Fprintln(diagnostics, "             Use --ssh-log-file PATH for a readable syslog file. Check the systemd-journal group of logban.service.")
		} else {
			if !slices.Contains(checkedPaths, selectedPath) {
				byPath[selectedPath] = sshSource
				checkedPaths = append(checkedPaths, selectedPath)
			}
			fmt.Fprintf(diagnostics, "      [OK] SSH %s (syslog_sshd, readable as %s)\n", selectedPath, *checkUser)
			if !selectedSample.hasSSH {
				fmt.Fprintf(diagnostics, "           No OpenSSH records in %d sample lines; verify this source when new records arrive.\n", selectedSample.lines)
			} else if selectedSample.matched == 0 {
				fmt.Fprintln(diagnostics, "           OpenSSH records found; no failed SSH events in the sample.")
			} else {
				fmt.Fprintf(diagnostics, "           Parsed %d failed SSH records in %d sample lines.\n", selectedSample.matched, selectedSample.lines)
			}
		}
	}
	if len(checkedPaths) == 0 && !journal {
		if !*allowEmpty {
			return errors.New("no usable log sources")
		}
		fmt.Fprintln(diagnostics, "      [WARN] No usable sources. Monitoring paused until a source and rule are configured.")
	}
	slices.Sort(checkedPaths)
	sources := namedLogSources(checkedPaths, byPath)
	// Preserve the vhost mapping only for files accepted by the access
	// checks. A shared file still gets one reader and one starter rule.
	domains := make(map[string][]string)
	for host, paths := range inventory.DomainAccessLogs {
		for _, path := range paths {
			clean := filepath.Clean(path)
			domains[clean] = append(domains[clean], host)
		}
	}
	for id, source := range sources {
		names := domains[source.Path]
		slices.Sort(names)
		source.Domains = slices.Compact(names)
		sources[id] = source
	}
	if journal {
		sources["system-journal"] = checkedLogSource{discoveredLog: discoveredLog{Format: parser.FormatJournal}}
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	document := map[string]any{"log_sources": sources}
	if *generateConfig {
		if *databasePath == "" {
			*databasePath = config.DefaultDatabasePath
		}
		document["database_path"] = filepath.Clean(*databasePath)
		document["start_position"] = "end"
		document["block_mode"] = config.BlockModeDryRun
		document["block_tcp_ports"] = []int{80, 443}
		rules := starterLogRules(sources)
		// Keep the global mode neutral so subsequent per-rule edits take effect.
		for i := range rules {
			rules[i].Action = *starterAction
		}
		document["engine"] = map[string][]starterLogRule{"rules": rules}
		fmt.Fprintf(diagnostics, "Prepared %d log sources and %d rules in %s mode\n", len(sources), len(rules), *starterAction)
		for _, rule := range rules {
			if sources[rule.LogSource].Format == parser.FormatJournal {
				fmt.Fprintf(diagnostics, "      [RULE] %s: %d records per IP in %s (%s)\n", rule.ID, rule.Threshold, rule.Window, rule.Action)
			} else if sources[rule.LogSource].Format == parser.FormatSyslogSSHD {
				fmt.Fprintf(diagnostics, "      [RULE] %s: 5 failed SSH authentication records per IP in 60s (%s)\n", rule.ID, rule.Action)
			}
		}
	}
	return encoder.Encode(document)
}

func namedLogSources(sortedPaths []string, byPath map[string]discoveredLog) map[string]checkedLogSource {
	baseIDs := make([]string, 0, len(sortedPaths))
	reserved := make(map[string]bool, len(sortedPaths))
	for _, path := range sortedPaths {
		base := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".log")
		label := strings.Join(strings.FieldsFunc(base, func(char rune) bool {
			return (char < 'a' || char > 'z') && (char < '0' || char > '9')
		}), "-")
		if label == "" {
			label = "log"
		}
		prefix := "nginx-"
		if byPath[path].Format == parser.FormatSyslogSSHD {
			prefix = "ssh-"
		}
		id := prefix + label
		baseIDs = append(baseIDs, id)
		reserved[id] = true
	}

	sources := make(map[string]checkedLogSource, len(sortedPaths))
	nextSuffix := make(map[string]int)
	for index, path := range sortedPaths {
		base := baseIDs[index]
		id := base
		if suffix := nextSuffix[base]; suffix != 0 {
			for {
				id = base + "-" + strconv.Itoa(suffix)
				suffix++
				if !reserved[id] {
					break
				}
			}
			nextSuffix[base] = suffix
		} else {
			nextSuffix[base] = 2
		}
		sources[id] = checkedLogSource{Path: path, discoveredLog: byPath[path]}
	}
	return sources
}

type starterLogRule struct {
	ID        string `json:"id"`
	LogSource string `json:"log_source"`
	Enabled   bool   `json:"enabled"`
	Type      string `json:"type"`
	Action    string `json:"action"`
	PathRegex string `json:"path_regex"`
	Window    string `json:"window"`
	Threshold int    `json:"threshold"`
	GroupBy   string `json:"group_by"`
}

func starterLogRules(sources map[string]checkedLogSource) []starterLogRule {
	ids := make([]string, 0, len(sources))
	for id := range sources {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	rules := make([]starterLogRule, 0, len(ids))
	for _, id := range ids {
		rule := starterLogRule{
			LogSource: id, Enabled: true, Type: "rate", Action: config.RuleActionDryRun, GroupBy: "ip",
		}
		switch sources[id].Format {
		case parser.FormatNginxError:
			rule.ID, rule.PathRegex, rule.Window, rule.Threshold = "basic-auth-"+id, "^/auth/basic/failure$", "60s", 5
		case parser.FormatJournal:
			// Count records per IP. Short bursts and sustained failures have separate windows.
			for _, preset := range []struct {
				name, path, window string
				threshold          int
			}{
				{"failed", "failed", "60s", 5}, {"invalid", "invalid-user", "60s", 3},
				{"slow", "failed", "10m", 15}, {"limit", "max-attempts", "5m", 2},
			} {
				rule.ID = "ssh-" + preset.name + "-" + id
				rule.PathRegex = "^/ssh/" + preset.path + "$"
				rule.Window, rule.Threshold = preset.window, preset.threshold
				rules = append(rules, rule)
			}
			continue
		case parser.FormatSyslogSSHD:
			rule.ID, rule.PathRegex, rule.Window, rule.Threshold = "ssh-password-"+id, "^/ssh/failed$", "60s", 5

		default:
			rule.ID, rule.PathRegex, rule.Window, rule.Threshold = "home-burst-"+id, "^/$", "5s", 10
		}
		rules = append(rules, rule)
	}
	return rules
}

func checkLogSource(path string, source discoveredLog, checkSystemdPaths bool) (logSample, error) {
	var sample logSample
	switch source.Format {
	case parser.FormatNginxCombined, parser.FormatNginxCustom, parser.FormatNginxError, parser.FormatSyslogSSHD:
	default:
		return sample, fmt.Errorf("unsupported log format %q", source.Format)
	}
	if source.Format == parser.FormatNginxCustom && strings.TrimSpace(source.LogFormat) == "" {
		return sample, errors.New("nginx_custom requires a log_format directive")
	}
	logParser, err := parser.New(source.Format, source.LogFormat)
	if err != nil {
		return sample, fmt.Errorf("invalid log format: %w", err)
	}
	if checkSystemdPaths {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return sample, err
		}
		// ProtectHome, PrivateTmp and PrivateDevices change the paths visible
		// to the service compared with a direct runuser check.
		for _, hidden := range []string{"/home", "/root", "/run/user", "/tmp", "/var/tmp", "/dev"} {
			if path == hidden || strings.HasPrefix(path, hidden+"/") ||
				resolved == hidden || strings.HasPrefix(resolved, hidden+"/") {
				return sample, errors.New("path is hidden by the systemd service")
			}
		}
	}
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return sample, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return sample, err
	}
	if !info.Mode().IsRegular() {
		return sample, errors.New("not a regular file")
	}
	if err := reader.CheckWatchDirectory(path); err != nil {
		return sample, err
	}
	isSSH := source.Format == parser.FormatSyslogSSHD
	var input io.Reader = file
	var start int64
	if isSSH {
		const sampleBytes = 64 << 10
		start = max(0, info.Size()-sampleBytes)
		input = io.NewSectionReader(file, start, info.Size()-start)
	}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	if start > 0 {
		scanner.Scan() // The sample may start in the middle of a record.
	}
	hasSyslog := false
	for i := 0; (isSSH || i < 32) && scanner.Scan(); i++ {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		sample.lines++
		if isSSH {
			hasSyslog = hasSyslog || parser.HasSyslogTimestamp(line)
			sample.hasSSH = sample.hasSSH || parser.IsOpenSSHSyslogRecord(line)
		}
		if _, err := logParser.Parse(line); err == nil {
			sample.matched++
		}
	}
	if err := scanner.Err(); err != nil {
		return sample, fmt.Errorf("read sample: %w", err)
	}
	if isSSH && (sample.lines != 0 || start > 0) && !hasSyslog {
		return sample, errors.New("no supported syslog timestamp in the log sample")
	}
	if sample.lines != 0 && sample.matched == 0 && (source.Format == parser.FormatNginxCombined || source.Format == parser.FormatNginxCustom) {
		return sample, fmt.Errorf("none of %d sample lines match %s", sample.lines, source.Format)
	}
	return sample, nil
}
