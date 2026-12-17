package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/it-nsk/logban/internal/hostpattern"
	"github.com/it-nsk/logban/internal/parser"
)

const DefaultPath = "/etc/logban/config.yaml"
const CompatibilityJSONPath = "/etc/logban/config.json"
const DefaultDatabasePath = "/var/lib/logban/logban.sqlite"

// Legacy paths are retained for upgrades from pre-LogBan installations.
const LegacyPath = "/etc/antiddos/config.json"
const LegacyDatabasePath = "/var/lib/antiddos/antiddos.sqlite"

// Older configuration files which omit block_mode retain their safe dry-run
// behavior. New installation templates explicitly use hybrid with a dry-run
// action on every rule.
const DefaultBlockMode = "dry_run"
const DefaultBlockDuration = 5 * time.Minute

// IPSetMaxTimeout is the largest timeout accepted by ipset.  It is smaller
// than 30 days: ipset stores the timeout in a kernel jiffies-based field.
// Keep this limit here as configuration validation, in addition to the
// defensive check in the iptables action, so an unsupported configuration
// never reaches a live host.
const IPSetMaxTimeout = 2147483 * time.Second

const (
	BlockModeDryRun    = "dry_run"
	BlockModeNFTables  = "nftables"
	BlockModeIPTables  = "iptables"
	BlockModeSoftBlock = "soft_block"
	BlockModeHybrid    = "hybrid"
)

const (
	RuleActionDryRun    = "dry_run"
	RuleActionNFTables  = "nftables"
	RuleActionIPTables  = "iptables"
	RuleActionSoftBlock = "soft_block"
	RuleActionCustom    = "custom"
)

const (
	LogFormatNginxCombined = "nginx_combined"
	LogFormatNginxCustom   = "nginx_custom"
	LogFormatNginxError    = "nginx_error"
	LogFormatJournal       = "journald"
	LogFormatSyslogSSHD    = "syslog_sshd"
	LogFormatNetfilterLog  = "netfilter_log"
)

const (
	defaultPathRegex = `^/$`
	defaultWindow    = 5 * time.Second
	defaultThreshold = 5
)

type LegacyConfig struct {
	LogFile       string // primary log path, retained for --log-file compatibility
	LogSources    []LogSourceConfig
	DatabasePath  string
	StartPosition string
	BlockMode     string
	BlockDuration time.Duration
	BlockTCPPorts []uint16
	Engine        EngineConfig
	SoftBlock     SoftBlockConfig
	CustomActions []CustomActionConfig
}

type CustomActionConfig struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Command string `json:"command"`
}

type SoftBlockConfig struct {
	CookieTTL time.Duration
	Sites     []SiteConfig
}

type SiteConfig struct {
	ID         string
	Hosts      []string
	LogSources []string
}

type LogSourceConfig struct {
	Domains        []string                `json:"domains,omitempty"`
	JournalParsers []parser.JournalPattern `json:"journal_parsers,omitempty"`
	ID             string                  `json:"-"`
	Path           string                  `json:"path"`
	// Paths are physical files belonging to this one logical source.  Path is
	// retained as the primary path for old configurations and API clients.
	Paths     []string `json:"paths,omitempty"`
	Format    string   `json:"format"`
	LogFormat string   `json:"log_format"`
}

type EngineConfig struct {
	Rules     []RuleConfig
	IgnoreIPs []string
}

type RuleConfig struct {
	ID      string
	Enabled bool
	// ExplicitlyDisabled distinguishes enabled:false from zero-value structs
	// built by internal callers and older tests, where Enabled was absent.
	ExplicitlyDisabled bool
	Type               string
	Action             string
	Command            string
	// BlockDuration overrides the service default for firewall actions. A zero
	// value retains LegacyConfig.BlockDuration.
	BlockDuration time.Duration
	// BlockPermanent requests an effectively non-expiring nftables lease.
	// It is deliberately unavailable to iptables/ipset, whose timeout model
	// cannot represent a durable lease safely.
	BlockPermanent bool
	// RepeatBlockMultiplier increases a later block for the same rule and IP.
	// A value of one disables escalation.
	RepeatBlockMultiplier  int
	RepeatBlockMaxDuration time.Duration
	LogSource              string
	PathRegex              string
	QueryRegex             string
	Statuses               []int
	Methods                []string
	UniqueBy               string
	Window                 time.Duration
	Threshold              int
	GroupBy                string
	IgnoreIPs              []string
}

// EffectiveRuleAction returns the action the daemon applies for a rule in the
// configured mode. A rule action takes precedence over the legacy global
// dry_run mode, so an action saved through the UI is not silently disabled by
// an old block_mode setting. Rules without an explicit action remain dry-run.
func EffectiveRuleAction(mode string, rule RuleConfig) string {
	switch mode {
	case BlockModeNFTables:
		return RuleActionNFTables
	case BlockModeIPTables:
		return RuleActionIPTables
	case BlockModeSoftBlock:
		return RuleActionSoftBlock
	case BlockModeHybrid:
		return rule.Action
	case BlockModeDryRun:
		if rule.Action != "" {
			return rule.Action
		}
		return RuleActionDryRun
	default:
		return ""
	}
}

func UsesSoftBlock(cfg LegacyConfig) bool {
	for _, rule := range cfg.Engine.Rules {
		if EffectiveRuleAction(cfg.BlockMode, rule) == RuleActionSoftBlock {
			return true
		}
	}
	return false
}

func UsesNFTables(cfg LegacyConfig) bool {
	for _, rule := range cfg.Engine.Rules {
		if EffectiveRuleAction(cfg.BlockMode, rule) == RuleActionNFTables {
			return true
		}
	}
	return false
}

// UsesIPTables reports whether an effective rule needs the iptables/ipset
// backend. Keeping this separate from UsesNFTables makes the capability and
// lifecycle decisions explicit at the composition boundary.
func UsesIPTables(cfg LegacyConfig) bool {
	for _, rule := range cfg.Engine.Rules {
		if EffectiveRuleAction(cfg.BlockMode, rule) == RuleActionIPTables {
			return true
		}
	}
	return false
}

func UsesFirewall(cfg LegacyConfig) bool { return UsesNFTables(cfg) || UsesIPTables(cfg) }

// ManualBlockAction reports the firewall backend used by a block added from
// the web interface. Prefer nftables when both backends are configured: it
// supports durations beyond ipset's kernel timeout ceiling.
func ManualBlockAction(cfg LegacyConfig) string {
	if UsesNFTables(cfg) {
		return RuleActionNFTables
	}
	if UsesIPTables(cfg) {
		return RuleActionIPTables
	}
	return RuleActionDryRun
}

type rawConfig struct {
	LogFile       string                     `json:"log_file"`
	LogSources    map[string]json.RawMessage `json:"log_sources"`
	DatabasePath  string                     `json:"database_path"`
	StartPosition string                     `json:"start_position"`
	BlockMode     string                     `json:"block_mode"`
	BlockDuration string                     `json:"block_duration"`
	BlockTCPPorts []int                      `json:"block_tcp_ports"`
	Engine        json.RawMessage            `json:"engine"`
	SoftBlock     rawSoftBlockConfig         `json:"soft_block"`
	CustomActions []CustomActionConfig       `json:"custom_actions"`
}

type rawSoftBlockConfig struct {
	CookieTTL string                   `json:"cookie_ttl"`
	Sites     map[string]rawSiteConfig `json:"sites"`
}

type rawSiteConfig struct {
	Hosts      []string `json:"hosts"`
	LogSources []string `json:"log_sources"`
}

type rawEngineConfig struct {
	Rules     []rawRuleConfig `json:"rules"`
	IgnoreIPs []string        `json:"ignore_ips"`
}

type rawRuleConfig struct {
	ID                     string   `json:"id"`
	Enabled                *bool    `json:"enabled"`
	Type                   string   `json:"type"`
	Action                 string   `json:"action"`
	Command                string   `json:"command"`
	BlockDuration          string   `json:"block_duration"`
	RepeatBlockMultiplier  int      `json:"repeat_block_multiplier"`
	RepeatBlockMaxDuration string   `json:"repeat_block_max_duration"`
	LogSource              *string  `json:"log_source"`
	PathRegex              *string  `json:"path_regex"`
	QueryRegex             string   `json:"query_regex"`
	Statuses               []int    `json:"statuses"`
	Methods                []string `json:"methods"`
	UniqueBy               string   `json:"unique_by"`
	Window                 *string  `json:"window"`
	Threshold              *int     `json:"threshold"`
	GroupBy                *string  `json:"group_by"`
	IgnoreIPs              []string `json:"ignore_ips"`
}

func LoadLegacy(path string) (LegacyConfig, error) { return LoadLegacyWithLogFile(path, "") }

func LoadLegacyWithLogFile(path, logFile string) (LegacyConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return LegacyConfig{}, fmt.Errorf("open config %q: %w", path, err)
	}
	defer file.Close()
	return decode(file, path, logFile)
}

func decode(input io.Reader, path, logFile string) (LegacyConfig, error) {
	var raw rawConfig
	decoder := json.NewDecoder(input)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return LegacyConfig{}, fmt.Errorf("decode config %q: %w", path, err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected data after the JSON object")
		}
		return LegacyConfig{}, fmt.Errorf("decode config %q: %w", path, err)
	}
	if logFile != "" {
		if len(raw.LogSources) != 0 {
			return LegacyConfig{}, fmt.Errorf("config %q: --log-file cannot be used with log_sources; edit log_sources in the config", path)
		}
		raw.LogFile = logFile
	}
	logSources, err := parseLogSources(raw.LogFile, raw.LogSources)
	if err != nil {
		return LegacyConfig{}, fmt.Errorf("config %q: %w", path, err)
	}
	if raw.DatabasePath == "" {
		raw.DatabasePath = DefaultDatabasePath
	}
	if !filepath.IsAbs(raw.DatabasePath) {
		return LegacyConfig{}, fmt.Errorf("config %q: database_path must be an absolute path", path)
	}
	if raw.StartPosition == "" {
		raw.StartPosition = "end"
	}
	if raw.StartPosition != "end" && raw.StartPosition != "beginning" {
		return LegacyConfig{}, fmt.Errorf("config %q: start_position must be %q or %q", path, "end", "beginning")
	}
	engineConfig, err := parseEngine(raw.Engine, logSources)
	if err != nil {
		return LegacyConfig{}, fmt.Errorf("config %q: %w", path, err)
	}
	blockMode := raw.BlockMode
	if blockMode == "" {
		blockMode = DefaultBlockMode
	}
	if blockMode != BlockModeDryRun && blockMode != BlockModeNFTables && blockMode != BlockModeIPTables && blockMode != BlockModeSoftBlock && blockMode != BlockModeHybrid {
		return LegacyConfig{}, fmt.Errorf("config %q: unsupported block_mode %q", path, blockMode)
	}
	blockDuration := DefaultBlockDuration
	if raw.BlockDuration != "" {
		blockDuration, err = ParseDuration(raw.BlockDuration)
		if err != nil {
			return LegacyConfig{}, fmt.Errorf("config %q: block_duration: %w", path, err)
		}
	}
	if err := validateCustomActions(raw.CustomActions, engineConfig); err != nil {
		return LegacyConfig{}, fmt.Errorf("config %q: %w", path, err)
	}
	if err := validateRuleActions(blockMode, blockDuration, engineConfig, raw.CustomActions); err != nil {
		return LegacyConfig{}, fmt.Errorf("config %q: %w", path, err)
	}
	softBlock, err := parseSoftBlock(raw.SoftBlock, blockMode, logSources, engineConfig)
	if err != nil {
		return LegacyConfig{}, fmt.Errorf("config %q: %w", path, err)
	}
	usedSources := make(map[string]bool)
	for _, rule := range engineConfig.Rules {
		usedSources[rule.LogSource] = true
	}
	for _, site := range softBlock.Sites {
		for _, id := range site.LogSources {
			usedSources[id] = true
		}
	}
	for _, source := range logSources {
		if !usedSources[source.ID] {
			return LegacyConfig{}, fmt.Errorf("config %q: log_sources[%q] is not referenced by any rule or CAPTCHA site", path, source.ID)
		}
	}
	blockTCPPorts := make([]uint16, 0, len(raw.BlockTCPPorts))
	seenPorts := make(map[int]struct{}, len(raw.BlockTCPPorts))
	for index, port := range raw.BlockTCPPorts {
		if port < 1 || port > 65535 {
			return LegacyConfig{}, fmt.Errorf("config %q: block_tcp_ports[%d] must be between 1 and 65535", path, index)
		}
		if _, exists := seenPorts[port]; exists {
			return LegacyConfig{}, fmt.Errorf("config %q: block_tcp_ports contains duplicate port %d", path, port)
		}
		seenPorts[port] = struct{}{}
		blockTCPPorts = append(blockTCPPorts, uint16(port))
	}
	primaryLog := ""
	if len(logSources) == 1 {
		primaryLog = logSources[0].Path
	}
	return LegacyConfig{
		LogFile: primaryLog, LogSources: logSources, DatabasePath: filepath.Clean(raw.DatabasePath),
		StartPosition: raw.StartPosition, BlockMode: blockMode, BlockDuration: blockDuration,
		BlockTCPPorts: blockTCPPorts, Engine: engineConfig, SoftBlock: softBlock, CustomActions: raw.CustomActions,
	}, nil
}

func parseSoftBlock(raw rawSoftBlockConfig, mode string, sources []LogSourceConfig, engine EngineConfig) (SoftBlockConfig, error) {
	softRules := make(map[string]string)
	for _, rule := range engine.Rules {
		if EffectiveRuleAction(mode, rule) == RuleActionSoftBlock {
			softRules[rule.ID] = rule.LogSource
		}
	}
	if len(softRules) == 0 && raw.CookieTTL == "" && len(raw.Sites) == 0 {
		return SoftBlockConfig{}, nil
	}
	ttl, err := time.ParseDuration(raw.CookieTTL)
	if err != nil || ttl < time.Minute || ttl > 24*time.Hour {
		return SoftBlockConfig{}, fmt.Errorf("soft_block.cookie_ttl must be between 1m and 24h")
	}
	if len(raw.Sites) == 0 || len(raw.Sites) > 32 {
		return SoftBlockConfig{}, fmt.Errorf("soft_block.sites must contain between 1 and 32 sites")
	}
	sourceByID := make(map[string]LogSourceConfig, len(sources))
	for _, source := range sources {
		sourceByID[source.ID] = source
	}
	assigned := make(map[string]string)
	hosts := make(map[string]string)
	ids := make([]string, 0, len(raw.Sites))
	for id := range raw.Sites {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := SoftBlockConfig{CookieTTL: ttl, Sites: make([]SiteConfig, 0, len(ids))}
	for _, id := range ids {
		if err := validateID(id); err != nil {
			return SoftBlockConfig{}, fmt.Errorf("soft_block.sites key %q: %w", id, err)
		}
		site := raw.Sites[id]
		if len(site.Hosts) == 0 || len(site.LogSources) == 0 {
			return SoftBlockConfig{}, fmt.Errorf("soft_block.sites[%q] requires hosts and log_sources", id)
		}
		seenHost := map[string]bool{}
		seenSource := map[string]bool{}
		for _, host := range site.Hosts {
			if !hostpattern.Valid(host) {
				return SoftBlockConfig{}, fmt.Errorf("soft_block.sites[%q] host %q must be lowercase ASCII/punycode or a leading *. wildcard", id, host)
			}
			if seenHost[host] {
				return SoftBlockConfig{}, fmt.Errorf("soft_block.sites[%q] repeats host %q", id, host)
			}
			seenHost[host] = true
			for otherHost, other := range hosts {
				if other != id && hostpattern.Overlap(host, otherHost) {
					return SoftBlockConfig{}, fmt.Errorf("host patterns %q and %q overlap across sites %q and %q", host, otherHost, id, other)
				}
			}
			hosts[host] = id
		}
		for _, sourceID := range site.LogSources {
			source, ok := sourceByID[sourceID]
			if !ok {
				return SoftBlockConfig{}, fmt.Errorf("soft_block.sites[%q] references unknown log source %q", id, sourceID)
			}
			if seenSource[sourceID] {
				return SoftBlockConfig{}, fmt.Errorf("soft_block.sites[%q] repeats log source %q", id, sourceID)
			}
			seenSource[sourceID] = true
			if other, exists := assigned[sourceID]; exists {
				return SoftBlockConfig{}, fmt.Errorf("log source %q is assigned to both sites %q and %q", sourceID, other, id)
			}
			assigned[sourceID] = id
			if source.Format != LogFormatNginxCustom || !strings.Contains(source.LogFormat, "$logban_response_origin") && !strings.Contains(source.LogFormat, "$antiddos_response_origin") {
				return SoftBlockConfig{}, fmt.Errorf("log source %q requires nginx_custom log_format with $logban_response_origin", sourceID)
			}
		}
		result.Sites = append(result.Sites, SiteConfig{ID: id, Hosts: append([]string(nil), site.Hosts...), LogSources: append([]string(nil), site.LogSources...)})
	}
	for ruleID, sourceID := range softRules {
		if _, ok := assigned[sourceID]; !ok {
			return SoftBlockConfig{}, fmt.Errorf("rule %q uses log source %q not assigned to a soft_block site", ruleID, sourceID)
		}
	}
	return result, nil
}

func parseLogSources(single string, named map[string]json.RawMessage) ([]LogSourceConfig, error) {
	if single != "" && len(named) != 0 {
		return nil, fmt.Errorf("log_file and log_sources cannot be used together")
	}
	if single != "" {
		if !filepath.IsAbs(single) {
			return nil, fmt.Errorf("log_file must be an absolute path")
		}
		path := filepath.Clean(single)
		return []LogSourceConfig{{ID: "default", Path: path, Paths: []string{path}, Format: LogFormatNginxCombined}}, nil
	}
	if named == nil {
		return nil, fmt.Errorf("log_file or log_sources is required")
	}
	result := make([]LogSourceConfig, 0, len(named))
	seenPaths := make(map[string]string, len(named))
	for id, rawSource := range named {
		if err := validateID(id); err != nil {
			return nil, fmt.Errorf("log_sources key %q: %w", id, err)
		}
		var source LogSourceConfig
		if err := json.Unmarshal(rawSource, &source.Path); err != nil {
			decoder := json.NewDecoder(bytes.NewReader(rawSource))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&source); err != nil {
				return nil, fmt.Errorf("log_sources[%q]: expected a path string or object with path, format, and log_format", id)
			}
		}
		if source.JournalParsers != nil {
			if source.Format != LogFormatJournal {
				return nil, fmt.Errorf("log_sources[%q]: journal_parsers requires journald", id)
			}
			if _, err := parser.NewJournal(source.JournalParsers); err != nil {
				return nil, fmt.Errorf("log_sources[%q]: %w", id, err)
			}
		}
		// Normalize the old SSH-only name without rewriting existing files.
		if source.Format == "journald_sshd" {
			source.Format = LogFormatJournal
		}
		if source.Format == LogFormatJournal {
			if source.Path != "" || len(source.Paths) != 0 || source.LogFormat != "" {
				return nil, fmt.Errorf("log_sources[%q]: journald takes no path, paths or log_format", id)
			}
			source.ID = id
			result = append(result, source)
			continue
		}
		paths := append([]string(nil), source.Paths...)
		if source.Path != "" {
			found := false
			for _, candidate := range paths {
				if filepath.Clean(candidate) == filepath.Clean(source.Path) {
					found = true
					break
				}
			}
			if !found {
				paths = append([]string{source.Path}, paths...)
			}
		}
		if len(paths) == 0 {
			return nil, fmt.Errorf("log_sources[%q]: missing file path", id)
		}
		if source.Path == "" {
			source.Path = paths[0]
		}
		if !filepath.IsAbs(source.Path) {
			return nil, fmt.Errorf("log_sources[%q] must be an absolute path", id)
		}
		if source.Format == "" {
			source.Format = LogFormatNginxCombined
		}
		switch source.Format {
		case LogFormatNginxCombined:
			if source.LogFormat != "" {
				return nil, fmt.Errorf("log_sources[%q]: log_format is only valid with format %q", id, LogFormatNginxCustom)
			}
		case LogFormatNginxCustom:
			if strings.TrimSpace(source.LogFormat) == "" {
				return nil, fmt.Errorf("log_sources[%q]: log_format is required with format %q", id, LogFormatNginxCustom)
			}
		case LogFormatNginxError, LogFormatSyslogSSHD, LogFormatNetfilterLog:
			if source.LogFormat != "" {
				return nil, fmt.Errorf("log_sources[%q]: log_format is not valid with format %q", id, source.Format)
			}
		default:
			return nil, fmt.Errorf("log_sources[%q]: unsupported format %q", id, source.Format)
		}
		cleanPaths := make([]string, 0, len(paths))
		local := map[string]bool{}
		for _, path := range paths {
			if !filepath.IsAbs(path) {
				return nil, fmt.Errorf("log_sources[%q] paths must be absolute", id)
			}
			path = filepath.Clean(path)
			if local[path] {
				return nil, fmt.Errorf("log_sources[%q] contains duplicate path %q", id, path)
			}
			if other, exists := seenPaths[path]; exists {
				return nil, fmt.Errorf("log_sources[%q] and log_sources[%q] use the same path %q", other, id, path)
			}
			local[path], seenPaths[path] = true, id
			cleanPaths = append(cleanPaths, path)
		}
		source.ID = id
		source.Path = filepath.Clean(source.Path)
		source.Paths = cleanPaths
		result = append(result, source)
	}
	// Reading the same SSH events twice would double-count failures per IP.
	journal, file := false, false
	for _, source := range result {
		switch source.Format {
		case LogFormatJournal:
			if journal || file {
				return nil, fmt.Errorf("journald must be the only SSH source")
			}
			journal = true
		case LogFormatSyslogSSHD:
			if journal {
				return nil, fmt.Errorf("journald must be the only SSH source")
			}
			file = true
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func parseEngine(data json.RawMessage, sources []LogSourceConfig) (EngineConfig, error) {
	if len(data) == 0 {
		if len(sources) != 1 {
			return EngineConfig{}, fmt.Errorf("engine.rules must be configured when multiple log_sources are configured")
		}
		defaults := defaultEngine()
		defaults.Rules[0].LogSource = sources[0].ID
		return defaults, nil
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return EngineConfig{}, fmt.Errorf("engine must be an object, not null")
	}
	var raw rawEngineConfig
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return EngineConfig{}, fmt.Errorf("decode engine: %w", err)
	}
	// Only an explicit empty source map and an explicit empty rule list mean standby.
	if len(raw.Rules) == 0 && (len(sources) != 0 || raw.Rules == nil) {
		return EngineConfig{}, fmt.Errorf("engine.rules must contain at least one rule")
	}
	result := EngineConfig{Rules: make([]RuleConfig, 0, len(raw.Rules)), IgnoreIPs: make([]string, 0, len(raw.IgnoreIPs))}
	ignoreIPs, err := parseIgnoreIPs(raw.IgnoreIPs, "engine.ignore_ips")
	if err != nil {
		return EngineConfig{}, err
	}
	result.IgnoreIPs = ignoreIPs
	sourceIDs := make(map[string]struct{}, len(sources))
	for _, source := range sources {
		sourceIDs[source.ID] = struct{}{}
	}
	ruleIDs := make(map[string]struct{}, len(raw.Rules))
	for index, rule := range raw.Rules {
		parsed, err := parseRule(rule)
		if err != nil {
			return EngineConfig{}, fmt.Errorf("engine.rules[%d]: %w", index, err)
		}
		if parsed.LogSource == "" {
			if len(sources) != 1 {
				return EngineConfig{}, fmt.Errorf("engine.rules[%d]: log_source is required when multiple log_sources are configured", index)
			}
			parsed.LogSource = sources[0].ID
		}
		if _, exists := sourceIDs[parsed.LogSource]; !exists {
			return EngineConfig{}, fmt.Errorf("engine.rules[%d]: unknown log_source %q", index, parsed.LogSource)
		}
		if _, exists := ruleIDs[parsed.ID]; exists {
			return EngineConfig{}, fmt.Errorf("engine.rules[%d]: duplicate id %q", index, parsed.ID)
		}
		ruleIDs[parsed.ID] = struct{}{}
		parsed.IgnoreIPs, err = parseIgnoreIPs(rule.IgnoreIPs, fmt.Sprintf("engine.rules[%d].ignore_ips", index))
		if err != nil {
			return EngineConfig{}, err
		}
		result.Rules = append(result.Rules, parsed)
	}
	return result, nil
}

func parseIgnoreIPs(values []string, field string) ([]string, error) {
	result := make([]string, 0, len(values))
	for index, value := range values {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			if address, addressErr := netip.ParseAddr(value); addressErr == nil {
				prefix = netip.PrefixFrom(address, address.BitLen())
			} else {
				return nil, fmt.Errorf("%s[%d]: invalid IP or CIDR %q", field, index, value)
			}
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, fmt.Errorf("%s[%d]: invalid IPv4-mapped prefix %q", field, index, value)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		result = append(result, prefix.String())
	}
	sort.Strings(result)
	return result, nil
}

func parseRule(raw rawRuleConfig) (RuleConfig, error) {
	if err := validateID(raw.ID); err != nil {
		return RuleConfig{}, fmt.Errorf("id: %w", err)
	}
	if raw.PathRegex == nil || raw.Window == nil || raw.Threshold == nil || raw.GroupBy == nil {
		return RuleConfig{}, fmt.Errorf("path_regex, window, threshold, and group_by are required")
	}
	if _, err := regexp.Compile(*raw.PathRegex); err != nil {
		return RuleConfig{}, fmt.Errorf("path_regex: %w", err)
	}
	if raw.QueryRegex != "" {
		if _, err := regexp.Compile(raw.QueryRegex); err != nil {
			return RuleConfig{}, fmt.Errorf("query_regex: %w", err)
		}
	}
	for _, status := range raw.Statuses {
		if status < 100 || status > 999 {
			return RuleConfig{}, fmt.Errorf("invalid HTTP status %d", status)
		}
	}
	methods, err := canonicalHTTPMethods(raw.Methods)
	if err != nil {
		return RuleConfig{}, err
	}
	window, err := time.ParseDuration(*raw.Window)
	if err != nil || window <= 0 {
		return RuleConfig{}, fmt.Errorf("window must be a positive duration")
	}
	if *raw.Threshold < 1 {
		return RuleConfig{}, fmt.Errorf("threshold must be at least 1")
	}
	blockDuration := time.Duration(0)
	blockPermanent := false
	repeatMultiplier := raw.RepeatBlockMultiplier
	repeatMax := time.Duration(0)
	if repeatMultiplier == 0 {
		repeatMultiplier = 1
	}
	if repeatMultiplier < 1 || repeatMultiplier > 16 {
		return RuleConfig{}, fmt.Errorf("repeat_block_multiplier must be between 1 and 16")
	}
	if raw.RepeatBlockMaxDuration != "" {
		var err error
		repeatMax, err = ParseDuration(raw.RepeatBlockMaxDuration)
		if err != nil || repeatMax < time.Second {
			return RuleConfig{}, fmt.Errorf("repeat_block_max_duration must be a positive duration")
		}
	}
	if repeatMultiplier > 1 && repeatMax == 0 {
		return RuleConfig{}, fmt.Errorf("repeat_block_max_duration is required when repeat_block_multiplier is greater than 1")
	}
	if raw.BlockDuration != "" {
		if raw.BlockDuration == "permanent" {
			blockPermanent = true
		} else {
			var err error
			blockDuration, err = ParseDuration(raw.BlockDuration)
			if err != nil || blockDuration < time.Second {
				return RuleConfig{}, fmt.Errorf("block_duration must be permanent or a positive duration")
			}
		}
	}
	ruleType := strings.TrimSpace(raw.Type)
	if ruleType == "" {
		ruleType = "rate"
	}
	if ruleType != "rate" && ruleType != "signature" && ruleType != "cardinality" {
		return RuleConfig{}, fmt.Errorf("unsupported rule type %q", ruleType)
	}
	if ruleType == "signature" && (*raw.Threshold != 1 || window != time.Second) {
		return RuleConfig{}, fmt.Errorf("signature rules require threshold=1 and window=1s")
	}
	if ruleType == "cardinality" && raw.UniqueBy != "path" && raw.UniqueBy != "destination_port" {
		return RuleConfig{}, fmt.Errorf("cardinality rules require unique_by path or destination_port")
	}
	if ruleType != "cardinality" {
		raw.UniqueBy = ""
	}
	if !supportedGroupField(*raw.GroupBy) {
		return RuleConfig{}, fmt.Errorf("unsupported group_by %q", *raw.GroupBy)
	}
	logSource := ""
	if raw.LogSource != nil {
		logSource = strings.TrimSpace(*raw.LogSource)
		if err := validateID(logSource); err != nil {
			return RuleConfig{}, fmt.Errorf("log_source: %w", err)
		}
	}
	enabled := true
	if raw.Enabled != nil {
		enabled = *raw.Enabled
	}
	return RuleConfig{ID: raw.ID, Enabled: enabled, ExplicitlyDisabled: raw.Enabled != nil && !*raw.Enabled, Type: ruleType, Action: strings.TrimSpace(raw.Action), Command: strings.TrimSpace(raw.Command), BlockDuration: blockDuration, BlockPermanent: blockPermanent, RepeatBlockMultiplier: repeatMultiplier, RepeatBlockMaxDuration: repeatMax, LogSource: logSource, PathRegex: *raw.PathRegex, QueryRegex: raw.QueryRegex, Statuses: raw.Statuses, Methods: methods, UniqueBy: raw.UniqueBy, Window: window, Threshold: *raw.Threshold, GroupBy: *raw.GroupBy}, nil
}

func canonicalHTTPMethods(values []string) ([]string, error) {
	allowed := map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		method := strings.ToUpper(strings.TrimSpace(value))
		if !allowed[method] {
			return nil, fmt.Errorf("unsupported HTTP method %q", value)
		}
		if !seen[method] {
			seen[method] = true
			result = append(result, method)
		}
	}
	sort.Strings(result)
	return result, nil
}

func validateCustomActions(actions []CustomActionConfig, engine EngineConfig) error {
	ids, names := map[string]bool{}, map[string]bool{}
	for i, a := range actions {
		id, name, command := strings.TrimSpace(a.ID), strings.TrimSpace(a.Name), strings.TrimSpace(a.Command)
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`).MatchString(id) || id == RuleActionDryRun || id == RuleActionNFTables || id == RuleActionIPTables || id == RuleActionSoftBlock || id == RuleActionCustom {
			return fmt.Errorf("custom_actions[%d]: invalid id", i)
		}
		if name == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
			return fmt.Errorf("custom_actions[%d]: invalid name", i)
		}
		if command == "" || len(command) > 4096 || strings.ContainsAny(command, "\r\n\x00") {
			return fmt.Errorf("custom_actions[%d]: invalid command", i)
		}
		parts := strings.Fields(command)
		if len(parts) == 0 || !strings.HasPrefix(parts[0], "/") {
			return fmt.Errorf("custom_actions[%d]: command must start with an absolute binary path", i)
		}
		unknownPlaceholders := strings.ReplaceAll(strings.ReplaceAll(command, "{ip}", ""), "{duration}", "")
		if strings.ContainsAny(unknownPlaceholders, "{}") {
			return fmt.Errorf("custom_actions[%d]: only {ip} and {duration} placeholders are allowed", i)
		}
		if ids[id] || names[strings.ToLower(name)] {
			return fmt.Errorf("custom action ids and names must be unique")
		}
		ids[id], names[strings.ToLower(name)] = true, true
	}
	for _, r := range engine.Rules {
		if strings.HasPrefix(r.Action, "custom:") && !ids[strings.TrimPrefix(r.Action, "custom:")] {
			return fmt.Errorf("rule %q references unknown custom action", r.ID)
		}
	}
	return nil
}

func validateRuleActions(mode string, defaultDuration time.Duration, engine EngineConfig, customActions []CustomActionConfig) error {
	customIDs := map[string]bool{}
	for _, a := range customActions {
		customIDs[a.ID] = true
	}
	for index, rule := range engine.Rules {
		action := rule.Action
		if mode == BlockModeHybrid && action == "" {
			return fmt.Errorf("engine.rules[%d]: action is required in hybrid mode", index)
		}
		if action != "" && action != RuleActionDryRun && action != RuleActionSoftBlock && action != RuleActionNFTables && action != RuleActionIPTables && action != RuleActionCustom && !(strings.HasPrefix(action, "custom:") && customIDs[strings.TrimPrefix(action, "custom:")]) {
			return fmt.Errorf("engine.rules[%d]: unsupported action %q", index, action)
		}
		if action == RuleActionCustom {
			parts := strings.Fields(rule.Command)
			if len(parts) == 0 || !strings.HasPrefix(parts[0], "/") || strings.ContainsAny(rule.Command, "\x00\r\n") {
				return fmt.Errorf("engine.rules[%d]: custom action command must start with an absolute binary path", index)
			}
			unknownPlaceholders := strings.ReplaceAll(strings.ReplaceAll(rule.Command, "{ip}", ""), "{duration}", "")
			if strings.ContainsAny(unknownPlaceholders, "{}") {
				return fmt.Errorf("engine.rules[%d]: custom action only permits {ip} and {duration} placeholders", index)
			}
		}
		effective := EffectiveRuleAction(mode, rule)
		if rule.RepeatBlockMultiplier > 1 && effective != RuleActionNFTables && effective != RuleActionIPTables {
			return fmt.Errorf("engine.rules[%d]: progressive blocking requires nftables or iptables", index)
		}
		if rule.BlockPermanent && effective == RuleActionIPTables {
			return fmt.Errorf("engine.rules[%d]: permanent blocks require nftables", index)
		}
		if effective == RuleActionIPTables {
			duration := defaultDuration
			if rule.BlockDuration != 0 {
				duration = rule.BlockDuration
			}
			if duration > IPSetMaxTimeout {
				return fmt.Errorf("engine.rules[%d]: iptables+ipset supports block_duration up to %s; use nftables for longer blocks", index, IPSetMaxTimeout)
			}
			if rule.RepeatBlockMaxDuration > IPSetMaxTimeout {
				return fmt.Errorf("engine.rules[%d]: iptables+ipset supports repeat_block_max_duration up to %s; use nftables for longer blocks", index, IPSetMaxTimeout)
			}
		}
		if (effective == RuleActionSoftBlock || effective == RuleActionNFTables || effective == RuleActionIPTables) && rule.GroupBy != "ip" {
			return fmt.Errorf("engine.rules[%d]: effective action %q requires group_by %q", index, effective, "ip")
		}
	}
	return nil
}

func defaultEngine() EngineConfig {
	return EngineConfig{Rules: []RuleConfig{{
		ID: "homepage", PathRegex: defaultPathRegex, Window: defaultWindow,
		Threshold: defaultThreshold, GroupBy: "ip", Action: RuleActionDryRun,
	}}}
}

func validateID(id string) error {
	if id == "" {
		return fmt.Errorf("must not be empty")
	}
	for _, char := range id {
		if unicode.IsSpace(char) || unicode.IsControl(char) {
			return fmt.Errorf("%q must not contain whitespace or control characters", id)
		}
	}
	return nil
}

func supportedGroupField(field string) bool {
	switch field {
	case "ip", "user_agent", "method", "path", "status":
		return true
	default:
		return false
	}
}
