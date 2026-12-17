// Package configservice edits rule path filters and allowlists while retaining
// every other field in the primary config.
package configservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/hostpattern"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/reader"
	"golang.org/x/sys/unix"
)

var ErrConflict = errors.New("config changed; reload it before saving")
var ErrFirewallConfirmation = errors.New("adding a firewall rule or changing its backend requires explicit confirmation")

type Service struct {
	Path string
	mu   sync.Mutex
}
type Rule struct {
	ID                     string   `json:"id"`
	Enabled                bool     `json:"enabled"`
	Type                   string   `json:"type,omitempty"`
	Action                 string   `json:"action,omitempty"`
	Command                string   `json:"command,omitempty"`
	BlockDuration          string   `json:"block_duration,omitempty"`
	RepeatBlockMultiplier  int      `json:"repeat_block_multiplier,omitempty"`
	RepeatBlockMaxDuration string   `json:"repeat_block_max_duration,omitempty"`
	LogSource              string   `json:"log_source"`
	PathRegex              string   `json:"path_regex"`
	QueryRegex             string   `json:"query_regex,omitempty"`
	Statuses               []int    `json:"statuses,omitempty"`
	Methods                []string `json:"methods,omitempty"`
	UniqueBy               string   `json:"unique_by,omitempty"`
	GroupBy                string   `json:"group_by"`
	Window                 string   `json:"window"`
	Threshold              int      `json:"threshold"`
	IgnoreIPs              []string `json:"ignore_ips"`
}
type Document struct {
	Revision          string                      `json:"revision"`
	WhitelistRevision string                      `json:"whitelist_revision"`
	IgnoreIPs         []string                    `json:"ignore_ips"`
	Rules             []Rule                      `json:"rules"`
	BlockDuration     string                      `json:"block_duration"`
	LogSources        []config.LogSourceConfig    `json:"-"`
	Sources           []Source                    `json:"sources"`
	BlockMode         string                      `json:"-"`
	ManualAction      string                      `json:"manual_action"`
	SoftBlock         json.RawMessage             `json:"soft_block,omitempty"`
	Actions           []config.CustomActionConfig `json:"actions"`
}
type Source struct {
	Domains   []string `json:"domains,omitempty"`
	ID        string   `json:"id"`
	Path      string   `json:"path"`
	Format    string   `json:"format"`
	LogFormat string   `json:"log_format,omitempty"`
	Type      string   `json:"type,omitempty"`
	Events    []string `json:"events,omitempty"`
	Traffic   bool     `json:"traffic,omitempty"`
}
type Update struct {
	Revision  string                `json:"revision"`
	IgnoreIPs *[]string             `json:"ignore_ips"`
	Rules     map[string]RuleUpdate `json:"rules"`
	// BlockMode is retained only for source compatibility with callers. The
	// web API no longer accepts a global mode: actions belong to rules.
	BlockMode         *string                      `json:"-"`
	CookieTTL         *string                      `json:"cookie_ttl,omitempty"`
	ConfirmRealBlocks bool                         `json:"confirm_real_blocks,omitempty"`
	AddRules          []Rule                       `json:"add_rules,omitempty"`
	DeleteRules       []string                     `json:"delete_rules,omitempty"`
	AddSources        []Source                     `json:"add_sources,omitempty"`
	Actions           *[]config.CustomActionConfig `json:"actions,omitempty"`
	PrepareCaptcha    *CaptchaPreparation          `json:"prepare_captcha,omitempty"`
	CaptchaSubdomains *CaptchaSubdomains           `json:"captcha_subdomains,omitempty"`
}
type CaptchaPreparation struct {
	Source            string `json:"source"`
	Host              string `json:"host"`
	CookieTTL         string `json:"cookie_ttl"`
	IncludeSubdomains bool   `json:"include_subdomains"`
}
type CaptchaSubdomains struct {
	Site string `json:"site"`
	Host string `json:"host"`
}
type RuleUpdate struct {
	Enabled                *bool     `json:"enabled,omitempty"`
	LogSource              *string   `json:"log_source,omitempty"`
	IgnoreIPs              *[]string `json:"ignore_ips"`
	PathRegex              *string   `json:"path_regex"`
	QueryRegex             *string   `json:"query_regex,omitempty"`
	Statuses               *[]int    `json:"statuses,omitempty"`
	Methods                *[]string `json:"methods,omitempty"`
	UniqueBy               *string   `json:"unique_by,omitempty"`
	Action                 *string   `json:"action,omitempty"`
	Command                *string   `json:"command,omitempty"`
	BlockDuration          *string   `json:"block_duration,omitempty"`
	RepeatBlockMultiplier  *int      `json:"repeat_block_multiplier,omitempty"`
	RepeatBlockMaxDuration *string   `json:"repeat_block_max_duration,omitempty"`
	Window                 *string   `json:"window,omitempty"`
	Threshold              *int      `json:"threshold,omitempty"`
	GroupBy                *string   `json:"group_by,omitempty"`
	Type                   *string   `json:"type,omitempty"`
}

func revision(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func knownCustomAction(actions []config.CustomActionConfig, action string) bool {
	if !strings.HasPrefix(action, "custom:") {
		return false
	}
	return containsAction(actions, strings.TrimPrefix(action, "custom:"))
}
func containsAction(actions []config.CustomActionConfig, id string) bool {
	for _, a := range actions {
		if a.ID == id {
			return true
		}
	}
	return false
}
func validateActionNames(actions []config.CustomActionConfig) error {
	seenID, seenName := map[string]bool{}, map[string]bool{}
	builtinNames := map[string]bool{"наблюдение": true, "блокировка nftables": true, "блокировка iptables": true, "проверка captcha": true}
	for _, a := range actions {
		id, name := strings.TrimSpace(a.ID), strings.TrimSpace(a.Name)
		if id == "" || len(id) > 64 || strings.ContainsAny(id, ":/\\\r\n\x00") {
			return fmt.Errorf("invalid custom action id")
		}
		key := strings.ToLower(name)
		if name == "" || builtinNames[key] || seenID[id] || seenName[key] {
			return fmt.Errorf("action names must be non-empty and unique")
		}
		seenID[id], seenName[key] = true, true
	}
	return nil
}
func (s *Service) read() ([]byte, os.FileInfo, error) {
	info, err := os.Lstat(s.Path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("config must be a regular file, not a symlink")
	}
	f, err := os.Open(s.Path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > 1<<20 {
		return nil, nil, fmt.Errorf("config exceeds 1 MiB")
	}
	return b, info, nil
}
func document(data []byte) (Document, error) {
	cfg, err := config.DecodeLegacy(bytes.NewReader(data))
	if err != nil {
		return Document{}, err
	}
	d := Document{Revision: revision(data), WhitelistRevision: config.WhitelistRevision(cfg), IgnoreIPs: cfg.Engine.IgnoreIPs, Rules: []Rule{}, Sources: []Source{}, BlockMode: cfg.BlockMode, BlockDuration: cfg.BlockDuration.String(), ManualAction: config.ManualBlockAction(cfg), Actions: cfg.CustomActions}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return Document{}, err
	}
	d.SoftBlock = raw["soft_block"]
	if d.IgnoreIPs == nil {
		d.IgnoreIPs = []string{}
	}
	for _, r := range cfg.Engine.Rules {
		ips := r.IgnoreIPs
		if ips == nil {
			ips = []string{}
		}
		blockDuration := ""
		if r.BlockPermanent {
			blockDuration = "permanent"
		} else if r.BlockDuration != 0 {
			blockDuration = r.BlockDuration.String()
		}
		repeatMax := ""
		if r.RepeatBlockMaxDuration != 0 {
			repeatMax = r.RepeatBlockMaxDuration.String()
		}
		d.Rules = append(d.Rules, Rule{ID: r.ID, Enabled: r.Enabled, Type: r.Type, Action: r.Action, Command: r.Command, BlockDuration: blockDuration, RepeatBlockMultiplier: r.RepeatBlockMultiplier, RepeatBlockMaxDuration: repeatMax, LogSource: r.LogSource, PathRegex: r.PathRegex, QueryRegex: r.QueryRegex, Statuses: r.Statuses, Methods: r.Methods, UniqueBy: r.UniqueBy, GroupBy: r.GroupBy, Window: r.Window.String(), Threshold: r.Threshold, IgnoreIPs: ips})
	}
	for _, v := range cfg.LogSources {
		d.Sources = append(d.Sources, Source{Domains: v.Domains, ID: v.ID, Path: v.Path, Format: v.Format, LogFormat: v.LogFormat})
	}
	return d, nil
}
func (s *Service) Read() (Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _, err := s.read()
	if err != nil {
		return Document{}, err
	}
	return document(b)
}
func (s *Service) Save(update Update) (Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := os.OpenFile(s.Path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return Document{}, fmt.Errorf("config directory is not writable: %w", err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return Document{}, ErrConflict
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	data, info, err := s.read()
	if err != nil {
		return Document{}, err
	}
	if revision(data) != update.Revision {
		return Document{}, ErrConflict
	}
	if update.BlockMode != nil {
		if *update.BlockMode != config.BlockModeDryRun && *update.BlockMode != config.BlockModeNFTables && *update.BlockMode != config.BlockModeIPTables && *update.BlockMode != config.BlockModeSoftBlock && *update.BlockMode != config.BlockModeHybrid {
			return Document{}, fmt.Errorf("unsupported block_mode %q", *update.BlockMode)
		}
		if (*update.BlockMode == config.BlockModeNFTables || *update.BlockMode == config.BlockModeIPTables || *update.BlockMode == config.BlockModeHybrid) && !update.ConfirmRealBlocks {
			return Document{}, fmt.Errorf("switching to real firewall blocking requires explicit confirmation")
		}
	}
	cfg, err := config.DecodeLegacy(bytes.NewReader(data))
	if err != nil {
		return Document{}, err
	}
	if update.IgnoreIPs != nil && len(*update.IgnoreIPs) > 4096 {
		return Document{}, fmt.Errorf("at most 4096 global whitelist entries")
	}
	known := map[string]bool{}
	for _, r := range cfg.Engine.Rules {
		known[r.ID] = true
	}
	knownSources := map[string]bool{}
	for _, source := range cfg.LogSources {
		knownSources[source.ID] = true
	}
	for _, source := range update.AddSources {
		knownSources[source.ID] = true
	}
	for id, ruleUpdate := range update.Rules {
		if !known[id] {
			return Document{}, fmt.Errorf("unknown rule %q", id)
		}
		if ruleUpdate.IgnoreIPs != nil && len(*ruleUpdate.IgnoreIPs) > 4096 {
			return Document{}, fmt.Errorf("at most 4096 whitelist entries per rule")
		}
		if ruleUpdate.LogSource != nil && !knownSources[*ruleUpdate.LogSource] {
			return Document{}, fmt.Errorf("unknown log source %q for rule %q", *ruleUpdate.LogSource, id)
		}
		if ruleUpdate.PathRegex != nil && len(*ruleUpdate.PathRegex) > 4096 {
			return Document{}, fmt.Errorf("path_regex for rule %q exceeds 4096 bytes", id)
		}
		if ruleUpdate.Window != nil {
			if _, err := time.ParseDuration(*ruleUpdate.Window); err != nil {
				return Document{}, fmt.Errorf("invalid window for rule %q: %w", id, err)
			}
		}
		if ruleUpdate.Threshold != nil && *ruleUpdate.Threshold < 1 {
			return Document{}, fmt.Errorf("threshold for rule %q must be at least 1", id)
		}
		if ruleUpdate.GroupBy != nil && *ruleUpdate.GroupBy != "ip" && *ruleUpdate.GroupBy != "path" {
			return Document{}, fmt.Errorf("unsupported group_by %q for rule %q", *ruleUpdate.GroupBy, id)
		}
		if ruleUpdate.Action != nil {
			action := *ruleUpdate.Action
			if action != "" && action != config.RuleActionDryRun && action != config.RuleActionSoftBlock && action != config.RuleActionNFTables && action != config.RuleActionIPTables && action != config.RuleActionCustom && !knownCustomAction(cfg.CustomActions, action) {
				return Document{}, fmt.Errorf("unsupported action %q for rule %q", action, id)
			}
			if action == config.RuleActionCustom && ruleUpdate.Command == nil {
				return Document{}, fmt.Errorf("custom action for rule %q requires command", id)
			}
			for _, current := range cfg.Engine.Rules {
				if current.ID == id && (action == config.RuleActionNFTables || action == config.RuleActionIPTables) && current.Action != action && !update.ConfirmRealBlocks {
					return Document{}, fmt.Errorf("switching a rule to real firewall blocking requires explicit confirmation")
				}
			}
		}
		if ruleUpdate.BlockDuration != nil {
			value := *ruleUpdate.BlockDuration
			if value != "" && value != "permanent" {
				duration, err := config.ParseDuration(value)
				if err != nil || duration < time.Second {
					return Document{}, fmt.Errorf("block_duration for rule %q must be permanent or a positive duration", id)
				}
			}
		}
		if ruleUpdate.RepeatBlockMultiplier != nil && (*ruleUpdate.RepeatBlockMultiplier < 1 || *ruleUpdate.RepeatBlockMultiplier > 16) {
			return Document{}, fmt.Errorf("repeat_block_multiplier for rule %q must be between 1 and 16", id)
		}
		if ruleUpdate.RepeatBlockMaxDuration != nil && *ruleUpdate.RepeatBlockMaxDuration != "" {
			duration, err := config.ParseDuration(*ruleUpdate.RepeatBlockMaxDuration)
			if err != nil || duration < time.Second {
				return Document{}, fmt.Errorf("repeat_block_max_duration for rule %q must be a positive duration", id)
			}
		}
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return Document{}, err
	}
	if update.Actions != nil {
		if err := validateActionNames(*update.Actions); err != nil {
			return Document{}, err
		}
		for _, current := range cfg.Engine.Rules {
			if strings.HasPrefix(current.Action, "custom:") && !containsAction(*update.Actions, strings.TrimPrefix(current.Action, "custom:")) {
				return Document{}, fmt.Errorf("custom action %q is used by rule %q", strings.TrimPrefix(current.Action, "custom:"), current.ID)
			}
		}
		rawActions, _ := json.Marshal(*update.Actions)
		raw["custom_actions"] = rawActions
	}
	if prep := update.PrepareCaptcha; prep != nil {
		if !hostpattern.ValidHost(prep.Host) || !strings.Contains(prep.Host, ".") {
			return Document{}, fmt.Errorf("invalid exact domain")
		}
		var selected *config.LogSourceConfig
		for i := range cfg.LogSources {
			if cfg.LogSources[i].ID == prep.Source {
				selected = &cfg.LogSources[i]
				break
			}
		}
		if selected == nil || selected.Format != config.LogFormatNginxCustom || !strings.Contains(selected.LogFormat, "$logban_response_origin") && !strings.Contains(selected.LogFormat, "$antiddos_response_origin") {
			return Document{}, fmt.Errorf("select an existing nginx_custom source containing $logban_response_origin")
		}
		// CAPTCHA reuses the selected backend source. Nginx must already emit
		// response_origin in that source; no extra CAPTCHA access log is created.
		id := prep.Source
		var sources map[string]json.RawMessage
		if err := json.Unmarshal(raw["log_sources"], &sources); err != nil || sources == nil {
			return Document{}, fmt.Errorf("CAPTCHA setup requires named log sources")
		}
		_ = sources
		var soft map[string]json.RawMessage
		if len(raw["soft_block"]) > 0 {
			if err := json.Unmarshal(raw["soft_block"], &soft); err != nil {
				return Document{}, err
			}
		}
		if soft == nil {
			soft = map[string]json.RawMessage{}
		}
		var sites map[string]json.RawMessage
		if len(soft["sites"]) > 0 {
			if err := json.Unmarshal(soft["sites"], &sites); err != nil {
				return Document{}, err
			}
		}
		if sites == nil {
			sites = map[string]json.RawMessage{}
		}
		if _, ok := sites[id]; ok {
			return Document{}, fmt.Errorf("CAPTCHA site %q already exists", id)
		}
		hosts := []string{prep.Host}
		if prep.IncludeSubdomains {
			hosts = append(hosts, "*."+prep.Host)
		}
		sites[id], _ = json.Marshal(map[string]any{"hosts": hosts, "log_sources": []string{id}})
		soft["sites"], _ = json.Marshal(sites)
		soft["cookie_ttl"], _ = json.Marshal(prep.CookieTTL)
		raw["soft_block"], _ = json.Marshal(soft)
	}
	if extend := update.CaptchaSubdomains; extend != nil {
		if !hostpattern.ValidHost(extend.Host) || !strings.Contains(extend.Host, ".") {
			return Document{}, fmt.Errorf("invalid exact domain")
		}
		var soft map[string]json.RawMessage
		if err := json.Unmarshal(raw["soft_block"], &soft); err != nil {
			return Document{}, fmt.Errorf("CAPTCHA site is not configured")
		}
		var sites map[string]json.RawMessage
		if err := json.Unmarshal(soft["sites"], &sites); err != nil {
			return Document{}, fmt.Errorf("CAPTCHA sites are invalid")
		}
		var site map[string]json.RawMessage
		if err := json.Unmarshal(sites[extend.Site], &site); err != nil || site == nil {
			return Document{}, fmt.Errorf("CAPTCHA site not found")
		}
		var hosts []string
		if err := json.Unmarshal(site["hosts"], &hosts); err != nil {
			return Document{}, err
		}
		found, already := false, false
		for _, host := range hosts {
			if host == extend.Host {
				found = true
			}
			if host == "*."+extend.Host {
				already = true
			}
		}
		if !found {
			return Document{}, fmt.Errorf("domain is not assigned to this CAPTCHA site")
		}
		if already {
			return Document{}, fmt.Errorf("subdomains are already configured")
		}
		hosts = append(hosts, "*."+extend.Host)
		site["hosts"], _ = json.Marshal(hosts)
		sites[extend.Site], _ = json.Marshal(site)
		soft["sites"], _ = json.Marshal(sites)
		raw["soft_block"], _ = json.Marshal(soft)
	}
	migratedLegacySource := false
	if len(update.AddSources) > 0 {
		if os.Getenv("LOGBAN_LOG_FILE") != "" || os.Getenv("ANTIDDOS_LOG_FILE") != "" {
			return Document{}, fmt.Errorf("cannot add named log sources while LOGBAN_LOG_FILE override is set; remove it from /etc/default/logban and restart the daemon")
		}
		var sources map[string]json.RawMessage
		if len(raw["log_sources"]) > 0 {
			if err := json.Unmarshal(raw["log_sources"], &sources); err != nil {
				return Document{}, err
			}
		}
		if sources == nil {
			sources = map[string]json.RawMessage{}
		}
		if len(raw["log_file"]) > 0 {
			var legacyPath string
			if err := json.Unmarshal(raw["log_file"], &legacyPath); err != nil || legacyPath == "" {
				return Document{}, fmt.Errorf("cannot migrate legacy log_file to named sources")
			}
			legacy, _ := json.Marshal(map[string]string{"path": legacyPath, "format": config.LogFormatNginxCombined})
			sources["default"] = legacy
			delete(raw, "log_file")
			migratedLegacySource = true
		}
		for _, added := range update.AddSources {
			if _, exists := sources[added.ID]; exists {
				return Document{}, fmt.Errorf("log source %q already exists", added.ID)
			}
			if added.ID == "" || len(added.ID) > 64 {
				return Document{}, fmt.Errorf("log source id must contain 1 to 64 characters")
			}
			if added.Format == config.LogFormatJournal {
				if added.Path != "" || added.LogFormat != "" {
					return Document{}, fmt.Errorf("journald does not use a file")
				}
				if err := reader.CheckJournal(); err != nil {
					return Document{}, fmt.Errorf("System journal unavailable: %w", err)
				}
				sources[added.ID], _ = json.Marshal(map[string]string{"format": added.Format})
				continue
			}
			if !filepath.IsAbs(added.Path) {
				return Document{}, fmt.Errorf("log source %q path must be absolute", added.ID)
			}
			if len(added.Path) > 4096 || strings.ContainsAny(added.Path, "\r\n\x00") {
				return Document{}, fmt.Errorf("log source %q path is invalid", added.ID)
			}
			file, err := os.Open(filepath.Clean(added.Path))
			if err != nil {
				return Document{}, fmt.Errorf("daemon cannot read log source %q at %q: %w", added.ID, added.Path, err)
			}
			info, statErr := file.Stat()
			_ = file.Close()
			if statErr != nil {
				return Document{}, fmt.Errorf("inspect log source %q: %w", added.ID, statErr)
			}
			if !info.Mode().IsRegular() {
				return Document{}, fmt.Errorf("log source %q path must resolve to a regular file", added.ID)
			}
			value := map[string]string{"path": filepath.Clean(added.Path), "format": added.Format}
			if added.LogFormat != "" {
				value["log_format"] = added.LogFormat
			}
			sources[added.ID], _ = json.Marshal(value)
		}
		raw["log_sources"], _ = json.Marshal(sources)
	}
	var engine map[string]json.RawMessage
	if len(raw["engine"]) > 0 {
		if err := json.Unmarshal(raw["engine"], &engine); err != nil {
			return Document{}, err
		}
	} else {
		engine = map[string]json.RawMessage{}
		var rules []map[string]any
		for _, r := range cfg.Engine.Rules {
			rule := map[string]any{"id": r.ID, "enabled": r.Enabled, "type": r.Type, "log_source": r.LogSource, "path_regex": r.PathRegex, "query_regex": r.QueryRegex, "statuses": r.Statuses, "methods": r.Methods, "unique_by": r.UniqueBy, "window": r.Window.String(), "threshold": r.Threshold, "group_by": r.GroupBy}
			if r.RepeatBlockMultiplier > 1 {
				rule["repeat_block_multiplier"] = r.RepeatBlockMultiplier
				rule["repeat_block_max_duration"] = r.RepeatBlockMaxDuration.String()
			}
			if r.BlockPermanent {
				rule["block_duration"] = "permanent"
			} else if r.BlockDuration != 0 {
				rule["block_duration"] = r.BlockDuration.String()
			}
			if r.Action != "" {
				rule["action"] = r.Action
			}
			if r.Command != "" {
				rule["command"] = r.Command
			}
			rules = append(rules, rule)
		}
		engine["rules"], _ = json.Marshal(rules)
	}
	if update.IgnoreIPs != nil {
		ips := *update.IgnoreIPs
		if ips == nil {
			ips = []string{}
		}
		engine["ignore_ips"], _ = json.Marshal(ips)
	}
	if update.BlockMode != nil {
		return Document{}, fmt.Errorf("global block_mode is no longer editable; set action on the rule")
	}
	if update.CookieTTL != nil {
		var soft map[string]json.RawMessage
		if len(raw["soft_block"]) == 0 || json.Unmarshal(raw["soft_block"], &soft) != nil || soft == nil {
			return Document{}, fmt.Errorf("soft_block must be configured before setting cookie TTL")
		}
		soft["cookie_ttl"], _ = json.Marshal(*update.CookieTTL)
		raw["soft_block"], _ = json.Marshal(soft)
	}
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal(engine["rules"], &rules); err != nil {
		return Document{}, err
	}
	if migratedLegacySource {
		for _, rule := range rules {
			if len(rule["log_source"]) == 0 {
				rule["log_source"], _ = json.Marshal("default")
			}
		}
	}
	// Older configurations used one global block mode. On the first web save,
	// preserve their effective behavior as explicit rule actions and move to
	// the per-rule routing mode.
	if cfg.BlockMode != config.BlockModeHybrid {
		byID := make(map[string]config.RuleConfig, len(cfg.Engine.Rules))
		for _, configured := range cfg.Engine.Rules {
			byID[configured.ID] = configured
		}
		for _, rule := range rules {
			var id string
			_ = json.Unmarshal(rule["id"], &id)
			configured := byID[id]
			action := configured.Action
			if action == "" {
				action = config.EffectiveRuleAction(cfg.BlockMode, configured)
			}
			if action == "" {
				action = config.RuleActionDryRun
			}
			rule["action"], _ = json.Marshal(action)
		}
		raw["block_mode"], _ = json.Marshal(config.BlockModeHybrid)
	}
	deleteSet := map[string]bool{}
	for _, id := range update.DeleteRules {
		if !known[id] {
			return Document{}, fmt.Errorf("unknown rule %q", id)
		}
		deleteSet[id] = true
	}
	if len(rules)-len(deleteSet)+len(update.AddRules) < 1 && len(knownSources) > 0 {
		return Document{}, fmt.Errorf("at least one rule must remain")
	}
	for _, added := range update.AddRules {
		if added.ID == "" || known[added.ID] {
			return Document{}, fmt.Errorf("rule id %q is empty or already exists", added.ID)
		}
		if added.LogSource == "" || added.PathRegex == "" || added.Window == "" || added.Threshold < 1 || added.GroupBy == "" {
			return Document{}, fmt.Errorf("new rule %q is incomplete", added.ID)
		}
		if _, err := time.ParseDuration(added.Window); err != nil {
			return Document{}, fmt.Errorf("invalid window for rule %q: %w", added.ID, err)
		}
		if added.GroupBy != "ip" && added.GroupBy != "path" {
			return Document{}, fmt.Errorf("unsupported group_by %q", added.GroupBy)
		}
		if added.Action != "" && added.Action != config.RuleActionDryRun && added.Action != config.RuleActionSoftBlock && added.Action != config.RuleActionNFTables && added.Action != config.RuleActionIPTables && added.Action != config.RuleActionCustom && !knownCustomAction(cfg.CustomActions, added.Action) {
			return Document{}, fmt.Errorf("unsupported action %q", added.Action)
		}
		if added.Action == config.RuleActionCustom && added.Command == "" {
			return Document{}, fmt.Errorf("custom action for rule %q requires command", added.ID)
		}
		if added.BlockDuration != "" && added.BlockDuration != "permanent" {
			duration, err := config.ParseDuration(added.BlockDuration)
			if err != nil || duration < time.Second {
				return Document{}, fmt.Errorf("block_duration for rule %q must be permanent or a positive duration", added.ID)
			}
		}
		if added.Type == "" {
			added.Type = "rate"
		}
		if added.Type != "rate" && added.Type != "signature" && added.Type != "cardinality" {
			return Document{}, fmt.Errorf("unsupported rule type %q", added.Type)
		}
		if added.Type == "signature" && (added.Window != "1s" || added.Threshold != 1) {
			return Document{}, fmt.Errorf("signature rule %q requires window 1s and threshold 1", added.ID)
		}
		m := map[string]any{"id": added.ID, "enabled": added.Enabled, "type": added.Type, "log_source": added.LogSource, "path_regex": added.PathRegex, "query_regex": added.QueryRegex, "statuses": added.Statuses, "methods": added.Methods, "unique_by": added.UniqueBy, "window": added.Window, "threshold": added.Threshold, "group_by": added.GroupBy, "ignore_ips": added.IgnoreIPs}
		if added.BlockDuration != "" {
			m["block_duration"] = added.BlockDuration
		}
		if added.Action != "" {
			m["action"] = added.Action
		}
		if added.Command != "" {
			m["command"] = added.Command
		}
		if added.RepeatBlockMultiplier > 1 {
			m["repeat_block_multiplier"] = added.RepeatBlockMultiplier
			m["repeat_block_max_duration"] = added.RepeatBlockMaxDuration
		}
		b, _ := json.Marshal(m)
		var rm map[string]json.RawMessage
		_ = json.Unmarshal(b, &rm)
		rules = append(rules, rm)
		known[added.ID] = true
	}
	filtered := rules[:0]
	for _, r := range rules {
		var id string
		_ = json.Unmarshal(r["id"], &id)
		if !deleteSet[id] {
			filtered = append(filtered, r)
		}
	}
	rules = filtered
	for _, r := range rules {
		var id string
		_ = json.Unmarshal(r["id"], &id)
		if ruleUpdate, ok := update.Rules[id]; ok {
			if ruleUpdate.Enabled != nil {
				r["enabled"], _ = json.Marshal(*ruleUpdate.Enabled)
			}
			if ruleUpdate.LogSource != nil {
				r["log_source"], _ = json.Marshal(*ruleUpdate.LogSource)
			}
			if ruleUpdate.Action != nil {
				if *ruleUpdate.Action == "" {
					delete(r, "action")
				} else {
					r["action"], _ = json.Marshal(*ruleUpdate.Action)
				}
			}
			if ruleUpdate.Command != nil {
				r["command"], _ = json.Marshal(*ruleUpdate.Command)
			}
			if ruleUpdate.BlockDuration != nil {
				if *ruleUpdate.BlockDuration == "" {
					delete(r, "block_duration")
				} else {
					r["block_duration"], _ = json.Marshal(*ruleUpdate.BlockDuration)
				}
			}
			if ruleUpdate.RepeatBlockMultiplier != nil {
				if *ruleUpdate.RepeatBlockMultiplier == 1 {
					delete(r, "repeat_block_multiplier")
					delete(r, "repeat_block_max_duration")
				} else {
					r["repeat_block_multiplier"], _ = json.Marshal(*ruleUpdate.RepeatBlockMultiplier)
				}
			}
			if ruleUpdate.RepeatBlockMaxDuration != nil {
				if *ruleUpdate.RepeatBlockMaxDuration == "" {
					delete(r, "repeat_block_max_duration")
				} else {
					r["repeat_block_max_duration"], _ = json.Marshal(*ruleUpdate.RepeatBlockMaxDuration)
				}
			}
			if ruleUpdate.IgnoreIPs != nil {
				ips := *ruleUpdate.IgnoreIPs
				if ips == nil {
					ips = []string{}
				}
				r["ignore_ips"], _ = json.Marshal(ips)
			}
			if ruleUpdate.PathRegex != nil {
				r["path_regex"], _ = json.Marshal(*ruleUpdate.PathRegex)
			}
			if ruleUpdate.QueryRegex != nil {
				r["query_regex"], _ = json.Marshal(*ruleUpdate.QueryRegex)
			}
			if ruleUpdate.Statuses != nil {
				r["statuses"], _ = json.Marshal(*ruleUpdate.Statuses)
			}
			if ruleUpdate.Methods != nil {
				r["methods"], _ = json.Marshal(*ruleUpdate.Methods)
			}
			if ruleUpdate.UniqueBy != nil {
				r["unique_by"], _ = json.Marshal(*ruleUpdate.UniqueBy)
			}
			if ruleUpdate.Window != nil {
				r["window"], _ = json.Marshal(*ruleUpdate.Window)
			}
			if ruleUpdate.Threshold != nil {
				r["threshold"], _ = json.Marshal(*ruleUpdate.Threshold)
			}
			if ruleUpdate.GroupBy != nil {
				r["group_by"], _ = json.Marshal(*ruleUpdate.GroupBy)
			}
			if ruleUpdate.Type != nil {
				r["type"], _ = json.Marshal(*ruleUpdate.Type)
			}
		}
	}
	engine["rules"], _ = json.Marshal(rules)
	raw["engine"], _ = json.Marshal(engine)
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return Document{}, err
	}
	out = append(out, '\n')
	validated, err := config.DecodeLegacy(bytes.NewReader(out))
	if err != nil {
		return Document{}, err
	}
	if _, err := blockpolicy.New(validated.BlockDuration); err != nil {
		return Document{}, err
	}
	for _, source := range validated.LogSources {
		softSource := false
		for _, site := range validated.SoftBlock.Sites {
			for _, sourceID := range site.LogSources {
				if sourceID == source.ID {
					softSource = true
				}
			}
		}
		if _, err := parser.NewWithOriginRequirement(source.Format, source.LogFormat, config.UsesSoftBlock(validated) && softSource); err != nil {
			return Document{}, err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".logban-config-*")
	if err != nil {
		return Document{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return Document{}, err
	}
	if stat, ok := info.Sys().(*unix.Stat_t); ok {
		// Preserve the group used by the daemon/web installation. The daemon owns
		// GUI-written replacements, so retaining a root uid is neither possible nor
		// required.
		if err := tmp.Chown(-1, int(stat.Gid)); err != nil {
			return Document{}, err
		}
	}
	if _, err := tmp.Write(out); err != nil {
		return Document{}, err
	}
	if err := tmp.Sync(); err != nil {
		return Document{}, err
	}
	if err := tmp.Close(); err != nil {
		return Document{}, err
	}
	// Catch external editor changes that happened while validation was running.
	latest, _, err := s.read()
	if err != nil {
		return Document{}, err
	}
	if revision(latest) != update.Revision {
		return Document{}, ErrConflict
	}
	if err := os.Rename(tmp.Name(), s.Path); err != nil {
		return Document{}, err
	}
	dir, err := os.Open(filepath.Dir(s.Path))
	if err != nil {
		return Document{}, err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return Document{}, err
	}
	return document(out)
}
