package configservice

import (
	"bytes"
	"encoding/json"
	"fmt"

	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/request"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

// ReadYAML09 returns the existing panel config shape for a YAML 0.9 file.
// Fields that the 0.8 panel cannot express are omitted from this projection.
func (s *Service) ReadYAML09() (Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, _, err := s.read()
	if err != nil {
		return Document{}, err
	}
	cfg, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		return Document{}, fmt.Errorf("invalid YAML 0.9 configuration: %w", err)
	}
	return yaml09Document(data, cfg)
}

func yaml09Document(data []byte, cfg config.YAML09Config) (Document, error) {
	doc := Document{
		Revision: revision(data), IgnoreIPs: append([]string{}, cfg.System.Whitelist...),
		Rules: []Rule{}, Sources: []Source{}, Actions: []config.CustomActionConfig{},
		BlockDuration: cfg.System.BlockDuration.String(), ManualAction: config.RuleActionDryRun,
	}
	doc.WhitelistRevision = revision([]byte(strings.Join(cfg.System.Whitelist, "\n")))
	if cfg.SoftBlock != nil {
		softBlock := map[string]any{"cookie_ttl": cfg.SoftBlock.CookieTTL.String(), "sites": map[string]any{}}
		sites := softBlock["sites"].(map[string]any)
		for id, site := range cfg.SoftBlock.Sites {
			sites[id] = map[string]any{"hosts": site.Hosts, "log_sources": site.LogSources}
		}
		encoded, err := json.Marshal(softBlock)
		if err != nil {
			return Document{}, err
		}
		doc.SoftBlock = encoded
	}

	sourceIDs := sortedYAMLKeys(cfg.Sources)
	for _, id := range sourceIDs {
		source := cfg.Sources[id]
		eventIDs := sortedYAMLKeys(source.Events)
		doc.Sources = append(doc.Sources, Source{ID: id, Path: source.Path, Format: source.Type, Type: source.Type, Events: eventIDs, Traffic: yamlSourceHasTraffic(source)})
	}

	ruleIDs := sortedYAMLKeys(cfg.Rules)
	for _, id := range ruleIDs {
		rule := panelRule(cfg, id)
		doc.Rules = append(doc.Rules, rule)
		if rule.Action == config.RuleActionNFTables || (rule.Action == config.RuleActionIPTables && doc.ManualAction == config.RuleActionDryRun) {
			doc.ManualAction = rule.Action
		}
	}
	return doc, nil
}

func yamlSourceHasTraffic(source config.YAML09Source) bool {
	for _, event := range source.Events {
		if event.Parse.Fields["path"] == request.FieldString && event.Parse.Fields["bytes"] == request.FieldInt {
			return true
		}
	}
	return false
}

func sortedYAMLKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func panelAction(action config.YAML09Action) string {
	switch action.Type {
	case "challenge":
		return config.RuleActionSoftBlock
	case "firewall":
		if action.Backend == "iptables" {
			return config.RuleActionIPTables
		}
		return config.RuleActionNFTables
	default:
		return config.RuleActionDryRun
	}
}

func panelConditionValue(conditions []config.YAML09Condition, field, operator string) string {
	for _, condition := range conditions {
		if condition.Field == field && condition.Operator == operator {
			if value, ok := condition.Value.(string); ok {
				return value
			}
		}
	}
	return ""
}

func panelIntConditions(conditions []config.YAML09Condition, field string) []int {
	result := []int{}
	for _, condition := range conditions {
		if condition.Field != field {
			continue
		}
		values := []any{condition.Value}
		if list, ok := condition.Value.([]any); ok {
			values = list
		}
		for _, value := range values {
			switch number := value.(type) {
			case int:
				result = append(result, number)
			case int64:
				result = append(result, int(number))
			case uint64:
				result = append(result, int(number))
			}
		}
	}
	return result
}

func panelStringConditions(conditions []config.YAML09Condition, field string) []string {
	result := []string{}
	for _, condition := range conditions {
		if condition.Field != field {
			continue
		}
		if value, ok := condition.Value.(string); ok {
			result = append(result, value)
		} else if values, ok := condition.Value.([]any); ok {
			for _, item := range values {
				if value, ok := item.(string); ok {
					result = append(result, value)
				}
			}
		}
	}
	return result
}

// SaveYAML09 applies the lossless subset of the existing panel update contract.
// It supports the global whitelist and common rate-rule controls while leaving
// universal conditions and all unrelated YAML nodes intact. Unsupported
// changes fail before the file is replaced.
func (s *Service) SaveYAML09(update Update) (Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireYAMLConfigLock(s.Path)
	if err != nil {
		return Document{}, err
	}
	defer releaseYAMLConfigLock(lock)
	data, info, err := s.read()
	if err != nil {
		return Document{}, err
	}
	if revision(data) != update.Revision {
		return Document{}, ErrConflict
	}
	cfg, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		return Document{}, fmt.Errorf("invalid YAML 0.9 configuration: %w", err)
	}
	patched, changed, err := patchYAML09Panel(data, cfg, update)
	if err != nil {
		return Document{}, err
	}
	if !changed {
		return yaml09Document(data, cfg)
	}
	validated, err := config.DecodeYAML09(bytes.NewReader(patched))
	if err != nil {
		return Document{}, fmt.Errorf("invalid YAML 0.9 panel update: %w", err)
	}
	if err := s.writeYAML(patched, info, update.Revision); err != nil {
		return Document{}, err
	}
	return yaml09Document(patched, validated)
}

func patchYAML09Panel(data []byte, cfg config.YAML09Config, update Update) ([]byte, bool, error) {
	if len(update.AddRules)+len(update.DeleteRules)+len(update.AddSources) > 0 || update.Actions != nil || update.PrepareCaptcha != nil || update.CaptchaSubdomains != nil || update.BlockMode != nil {
		return nil, false, fmt.Errorf("this panel change is not supported for YAML 0.9")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, false, err
	}
	root := document.Content[0]
	system := mappingValue(root, "system")
	changed := false
	if update.IgnoreIPs != nil {
		if len(*update.IgnoreIPs) > 4096 {
			return nil, false, fmt.Errorf("at most 4096 whitelist entries")
		}
		if !slices.Equal(cfg.System.Whitelist, *update.IgnoreIPs) {
			if system == nil || system.Kind != yaml.MappingNode {
				return nil, false, fmt.Errorf("cannot edit indirect YAML system settings")
			}
			var value yaml.Node
			if err := value.Encode(*update.IgnoreIPs); err != nil {
				return nil, false, err
			}
			setMappingValue(system, "whitelist", &value)
			changed = true
		}
	}
	if update.CookieTTL != nil && *update.CookieTTL != "" {
		return nil, false, fmt.Errorf("changing CAPTCHA cookie_ttl from this panel is not supported for YAML 0.9")
	}
	for id, patch := range update.Rules {
		rule, exists := cfg.Rules[id]
		if !exists {
			return nil, false, fmt.Errorf("unknown rule %q", id)
		}
		if err := validatePanelRuleNoop(cfg, id, patch); err != nil {
			return nil, false, err
		}
		node := mappingValue(mappingValue(root, "rules"), id)
		if node == nil || node.Kind != yaml.MappingNode {
			return nil, false, fmt.Errorf("cannot edit indirect YAML rule %q", id)
		}
		if patch.Window != nil && rule.Window.String() != *patch.Window {
			setScalar(node, "window", *patch.Window)
			changed = true
		}
		if patch.Threshold != nil && rule.Threshold != *patch.Threshold {
			setInteger(node, "threshold", strconv.Itoa(*patch.Threshold))
			changed = true
		}
		if patch.PathRegex != nil && *patch.PathRegex != panelConditionValue(rule.Conditions, "path", "regex") {
			if err := patchPathRegex(root, cfg, id, *patch.PathRegex); err != nil {
				return nil, false, err
			}
			changed = true
		}
	}
	if !changed {
		return data, false, nil
	}
	encoded, err := yaml.Marshal(&document)
	return encoded, true, err
}

func panelRule(cfg config.YAML09Config, id string) Rule {
	rule := cfg.Rules[id]
	source, _, _ := strings.Cut(rule.Event, ".")
	projected := Rule{
		ID: id, Enabled: true, Type: "rate", Action: panelAction(cfg.Actions[rule.Action]),
		LogSource: source, GroupBy: "ip", Window: rule.Window.String(), Threshold: rule.Threshold,
		PathRegex:  panelConditionValue(rule.Conditions, "path", "regex"),
		QueryRegex: panelConditionValue(rule.Conditions, "query", "regex"),
		Statuses:   panelIntConditions(rule.Conditions, "status"), Methods: panelStringConditions(rule.Conditions, "method"),
		RepeatBlockMultiplier: max(1, rule.RepeatBlockMultiplier),
	}
	if rule.BlockPermanent {
		projected.BlockDuration = "permanent"
	} else if rule.BlockDuration > 0 {
		projected.BlockDuration = rule.BlockDuration.String()
	}
	if rule.RepeatBlockMaxDuration > 0 {
		projected.RepeatBlockMaxDuration = rule.RepeatBlockMaxDuration.String()
	}
	return projected
}

func validatePanelRuleNoop(cfg config.YAML09Config, id string, patch RuleUpdate) error {
	projected := panelRule(cfg, id)
	unsupported := func(field string) error {
		return fmt.Errorf("rules[%q]: edit %s in the YAML file", id, field)
	}
	if patch.Enabled != nil && *patch.Enabled != projected.Enabled {
		return unsupported("enabled")
	}
	if patch.LogSource != nil && *patch.LogSource != projected.LogSource {
		return unsupported("log_source")
	}
	if patch.QueryRegex != nil && *patch.QueryRegex != projected.QueryRegex {
		return unsupported("query_regex")
	}
	if patch.Statuses != nil && !slices.Equal(*patch.Statuses, projected.Statuses) {
		return unsupported("statuses")
	}
	if patch.Methods != nil && !slices.Equal(*patch.Methods, projected.Methods) {
		return unsupported("methods")
	}
	if patch.GroupBy != nil && *patch.GroupBy != projected.GroupBy {
		return unsupported("group_by")
	}
	if patch.UniqueBy != nil && *patch.UniqueBy != "" {
		return unsupported("unique_by")
	}
	if patch.Type != nil && *patch.Type != "rate" {
		return unsupported("type")
	}
	if patch.Command != nil && *patch.Command != "" {
		return unsupported("command")
	}
	if patch.IgnoreIPs != nil && len(*patch.IgnoreIPs) > 0 {
		return unsupported("ignore_ips")
	}
	if patch.Action != nil && *patch.Action != projected.Action {
		return unsupported("action")
	}
	if patch.BlockDuration != nil && *patch.BlockDuration != projected.BlockDuration {
		return unsupported("block_duration")
	}
	if patch.RepeatBlockMultiplier != nil && *patch.RepeatBlockMultiplier != projected.RepeatBlockMultiplier {
		return unsupported("repeat_block_multiplier")
	}
	if patch.RepeatBlockMaxDuration != nil && *patch.RepeatBlockMaxDuration != projected.RepeatBlockMaxDuration {
		return unsupported("repeat_block_max_duration")
	}
	if patch.Threshold != nil && *patch.Threshold < 1 {
		return fmt.Errorf("threshold for rule %q must be at least 1", id)
	}
	if patch.Window != nil {
		window, err := time.ParseDuration(*patch.Window)
		if err != nil || window <= 0 {
			return fmt.Errorf("invalid window for rule %q", id)
		}
	}
	return nil
}

func patchPathRegex(root *yaml.Node, cfg config.YAML09Config, id, value string) error {
	rule := cfg.Rules[id]
	sourceID, eventID, _ := strings.Cut(rule.Event, ".")
	event := cfg.Sources[sourceID].Events[eventID]
	if event.Parse.Fields["path"] != request.FieldString {
		return fmt.Errorf("rule %q event has no string path field", id)
	}
	if len(value) > 4096 {
		return fmt.Errorf("path_regex for rule %q exceeds 4096 bytes", id)
	}
	if value != "" {
		if _, err := regexp.Compile(value); err != nil {
			return fmt.Errorf("invalid path_regex for rule %q: %w", id, err)
		}
	}
	ruleNode := mappingValue(mappingValue(root, "rules"), id)
	conditions := mappingValue(ruleNode, "conditions")
	if conditions == nil || conditions.Kind != yaml.SequenceNode {
		return fmt.Errorf("rule %q conditions are missing", id)
	}
	matching := -1
	for i, condition := range conditions.Content {
		if scalarValue(mappingValue(condition, "field")) == "path" && scalarValue(mappingValue(condition, "operator")) == "regex" {
			if matching >= 0 {
				return fmt.Errorf("rule %q has multiple path regex conditions; refusing ambiguous edit", id)
			}
			matching = i
		}
	}
	if value == "" {
		if matching < 0 {
			return nil
		}
		if len(conditions.Content) <= 1 {
			return fmt.Errorf("rule %q must keep at least one condition", id)
		}
		conditions.Content = append(conditions.Content[:matching], conditions.Content[matching+1:]...)
		return nil
	}
	if matching >= 0 {
		setScalar(conditions.Content[matching], "value", value)
		return nil
	}
	newCondition := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, item := range [][2]string{{"field", "path"}, {"operator", "regex"}, {"value", value}} {
		newCondition.Content = append(newCondition.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item[0]}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item[1]})
	}
	conditions.Content = append(conditions.Content, newCondition)
	return nil
}

func scalarValue(node *yaml.Node) string {
	if node != nil && node.Kind == yaml.ScalarNode {
		return node.Value
	}
	return ""
}

func setScalar(node *yaml.Node, key, value string) {
	current := mappingValue(node, key)
	if current != nil {
		current.Value = value
		current.Tag = "!!str"
		current.Kind = yaml.ScalarNode
		return
	}
	setMappingValue(node, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
}

func setInteger(node *yaml.Node, key, value string) {
	current := mappingValue(node, key)
	if current != nil {
		current.Value = value
		current.Tag = "!!int"
		current.Kind = yaml.ScalarNode
		return
	}
	setMappingValue(node, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: value})
}

func acquireYAMLConfigLock(path string) (*os.File, error) {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("config directory is not writable: %w", err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, ErrConflict
	}
	return lock, nil
}

func releaseYAMLConfigLock(lock *os.File) {
	_ = unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	_ = lock.Close()
}

func (s *Service) writeYAML(data []byte, info os.FileInfo, expected string) error {
	path := s.Path
	tmp, err := os.CreateTemp(filepath.Dir(path), ".logban-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if stat, ok := info.Sys().(*unix.Stat_t); ok {
		if err := tmp.Chown(-1, int(stat.Gid)); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	latest, _, err := s.read()
	if err != nil {
		return err
	}
	if revision(latest) != expected {
		return ErrConflict
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
