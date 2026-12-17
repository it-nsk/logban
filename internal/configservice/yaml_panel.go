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
	if len(update.AddSources) > 0 || update.Actions != nil || update.PrepareCaptcha != nil || update.CaptchaSubdomains != nil || update.BlockMode != nil {
		return nil, false, fmt.Errorf("this panel change is not supported for YAML 0.9")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, false, err
	}
	root := document.Content[0]
	rulesNode := mappingValue(root, "rules")
	if rulesNode == nil || rulesNode.Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("YAML rules mapping is missing")
	}
	system := mappingValue(root, "system")
	changed := false
	deletedIDs := make(map[string]bool, len(update.DeleteRules))
	for _, id := range update.DeleteRules {
		if deletedIDs[id] {
			return nil, false, fmt.Errorf("rule %q appears more than once in delete_rules", id)
		}
		deletedIDs[id] = true
		if _, exists := cfg.Rules[id]; !exists {
			return nil, false, fmt.Errorf("unknown rule %q", id)
		}
		removeMappingValue(rulesNode, id)
		changed = true
	}
	for _, added := range update.AddRules {
		if added.ID == "" {
			return nil, false, fmt.Errorf("new rule ID is required")
		}
		if _, exists := cfg.Rules[added.ID]; exists || mappingValue(rulesNode, added.ID) != nil {
			return nil, false, fmt.Errorf("rule %q already exists", added.ID)
		}
		if (added.Action == config.RuleActionNFTables || added.Action == config.RuleActionIPTables) && !update.ConfirmRealBlocks {
			return nil, false, ErrFirewallConfirmation
		}
		encoded, err := panelRuleYAML(cfg, added)
		if err != nil {
			return nil, false, err
		}
		rulesNode.Content = append(rulesNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: added.ID}, encoded)
		changed = true
	}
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
		softBlock := mappingValue(root, "soft_block")
		if softBlock == nil || softBlock.Kind != yaml.MappingNode {
			return nil, false, fmt.Errorf("CAPTCHA sites must be configured before changing cookie_ttl")
		}
		setScalar(softBlock, "cookie_ttl", *update.CookieTTL)
		changed = true
	}
	for id, patch := range update.Rules {
		for _, added := range update.AddRules {
			if added.ID == id {
				return nil, false, fmt.Errorf("rule %q cannot be added and updated in one request", id)
			}
		}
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
		if patch.LogSource != nil && *patch.LogSource != strings.SplitN(rule.Event, ".", 2)[0] {
			source, exists := cfg.Sources[*patch.LogSource]
			if !exists {
				return nil, false, fmt.Errorf("unknown source %q", *patch.LogSource)
			}
			eventID := matchingPanelEvent(source, rule.Conditions)
			if eventID == "" {
				return nil, false, fmt.Errorf("source %q has no event matching the rule conditions", *patch.LogSource)
			}
			setScalar(node, "event", *patch.LogSource+"."+eventID)
			rule.Event = *patch.LogSource + "." + eventID
			changed = true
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
			pathCfg := cfg
			pathCfg.Rules = make(map[string]config.YAML09Rule, len(cfg.Rules))
			for key, value := range cfg.Rules {
				pathCfg.Rules[key] = value
			}
			pathCfg.Rules[id] = rule
			if err := patchPathRegex(root, pathCfg, id, *patch.PathRegex); err != nil {
				return nil, false, err
			}
			changed = true
		}
		if patch.QueryRegex != nil && *patch.QueryRegex != panelConditionValue(rule.Conditions, "query", "regex") {
			if err := patchPanelCondition(node, "query", "regex", *patch.QueryRegex, *patch.QueryRegex != ""); err != nil {
				return nil, false, err
			}
			changed = true
		}
		if patch.Statuses != nil && !slices.Equal(*patch.Statuses, panelIntConditions(rule.Conditions, "status")) {
			if err := patchPanelCondition(node, "status", "in", *patch.Statuses, len(*patch.Statuses) != 0); err != nil {
				return nil, false, err
			}
			changed = true
		}
		if patch.Methods != nil && !slices.Equal(*patch.Methods, panelStringConditions(rule.Conditions, "method")) {
			if err := patchPanelCondition(node, "method", "in", *patch.Methods, len(*patch.Methods) != 0); err != nil {
				return nil, false, err
			}
			changed = true
		}
		if patch.Action != nil && *patch.Action != panelAction(cfg.Actions[rule.Action]) {
			if (*patch.Action == config.RuleActionNFTables || *patch.Action == config.RuleActionIPTables) && !update.ConfirmRealBlocks {
				return nil, false, ErrFirewallConfirmation
			}
			actionID, created, err := ensurePanelAction(root, cfg, *patch.Action)
			if err != nil {
				return nil, false, err
			}
			setScalar(node, "action", actionID)
			changed = true
			if created {
				cfg.Actions[actionID] = actionForPanel(*patch.Action)
			}
		}
		if patch.BlockDuration != nil && *patch.BlockDuration != panelRule(cfg, id).BlockDuration {
			if *patch.BlockDuration == "permanent" {
				setScalar(node, "block_permanent", "true")
				removeMappingValue(node, "block_duration")
			} else if *patch.BlockDuration == "" {
				removeMappingValue(node, "block_duration")
				removeMappingValue(node, "block_permanent")
			} else {
				setScalar(node, "block_duration", *patch.BlockDuration)
				removeMappingValue(node, "block_permanent")
			}
			changed = true
		}
		if patch.RepeatBlockMultiplier != nil && *patch.RepeatBlockMultiplier != panelRule(cfg, id).RepeatBlockMultiplier {
			if *patch.RepeatBlockMultiplier <= 1 {
				removeMappingValue(node, "repeat_block_multiplier")
				removeMappingValue(node, "repeat_block_max_duration")
			} else {
				setInteger(node, "repeat_block_multiplier", strconv.Itoa(*patch.RepeatBlockMultiplier))
			}
			changed = true
		}
		if patch.RepeatBlockMaxDuration != nil && *patch.RepeatBlockMaxDuration != panelRule(cfg, id).RepeatBlockMaxDuration {
			if *patch.RepeatBlockMaxDuration == "" {
				removeMappingValue(node, "repeat_block_max_duration")
			} else {
				setScalar(node, "repeat_block_max_duration", *patch.RepeatBlockMaxDuration)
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

func matchingPanelEvent(source config.YAML09Source, conditions []config.YAML09Condition) string {
	for _, eventID := range sortedYAMLKeys(source.Events) {
		event := source.Events[eventID]
		fields := map[string]request.FieldType{"timestamp": request.FieldDateTime}
		if event.Parse.IP == "ip" {
			fields["ip"] = request.FieldIP
		}
		for field, fieldType := range event.Parse.Fields {
			fields[field] = fieldType
		}
		valid := true
		for _, condition := range conditions {
			fieldType, ok := fields[condition.Field]
			if !ok || (condition.Operator == "regex" && fieldType != request.FieldString) {
				valid = false
				break
			}
		}
		if valid {
			return eventID
		}
	}
	return ""
}

func patchPanelCondition(rule *yaml.Node, field, operator string, value any, include bool) error {
	conditions := mappingValue(rule, "conditions")
	if conditions == nil || conditions.Kind != yaml.SequenceNode {
		return fmt.Errorf("rule conditions must be a sequence")
	}
	kept := conditions.Content[:0]
	for _, item := range conditions.Content {
		if scalarValue(mappingValue(item, "field")) == field {
			continue
		}
		kept = append(kept, item)
	}
	conditions.Content = kept
	if !include {
		return nil
	}
	encoded, err := yaml.Marshal(config.YAML09Condition{Field: field, Operator: operator, Value: value})
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(encoded, &doc); err != nil || len(doc.Content) != 1 {
		return fmt.Errorf("encode condition for field %q", field)
	}
	conditions.Content = append(conditions.Content, doc.Content[0])
	return nil
}

func actionForPanel(action string) config.YAML09Action {
	switch action {
	case config.RuleActionSoftBlock:
		return config.YAML09Action{Type: "challenge"}
	case config.RuleActionNFTables:
		return config.YAML09Action{Type: "firewall", Backend: "nftables"}
	case config.RuleActionIPTables:
		return config.YAML09Action{Type: "firewall", Backend: "iptables"}
	default:
		return config.YAML09Action{Type: "void", DedupeFor: time.Minute}
	}
}

func ensurePanelAction(root *yaml.Node, cfg config.YAML09Config, action string) (string, bool, error) {
	for _, id := range sortedYAMLKeys(cfg.Actions) {
		if panelAction(cfg.Actions[id]) == action {
			return id, false, nil
		}
	}
	if action != config.RuleActionDryRun && action != config.RuleActionSoftBlock && action != config.RuleActionNFTables && action != config.RuleActionIPTables {
		return "", false, fmt.Errorf("unsupported YAML rule action %q", action)
	}
	base := map[string]string{
		config.RuleActionDryRun: "panel_observe", config.RuleActionSoftBlock: "panel_challenge",
		config.RuleActionNFTables: "panel_firewall_nftables", config.RuleActionIPTables: "panel_firewall_iptables",
	}[action]
	id := base
	for suffix := 2; mappingValue(mappingValue(root, "actions"), id) != nil; suffix++ {
		id = fmt.Sprintf("%s_%d", base, suffix)
	}
	actions := mappingValue(root, "actions")
	if actions == nil {
		actions = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMappingValue(root, "actions", actions)
	}
	actionValue := map[string]any{"type": actionForPanel(action).Type}
	if action == config.RuleActionDryRun {
		actionValue["dedupe_for"] = "1m"
	}
	if action == config.RuleActionNFTables || action == config.RuleActionIPTables {
		actionValue["backend"] = actionForPanel(action).Backend
	}
	encoded, err := yaml.Marshal(actionValue)
	if err != nil {
		return "", false, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(encoded, &doc); err != nil || len(doc.Content) != 1 {
		return "", false, fmt.Errorf("encode YAML action %q", action)
	}
	setMappingValue(actions, id, doc.Content[0])
	return id, true, nil
}

func removeMappingValue(mapping *yaml.Node, key string) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
	}
}

func panelRuleYAML(cfg config.YAML09Config, rule Rule) (*yaml.Node, error) {
	if rule.Type != "" && rule.Type != "rate" {
		return nil, fmt.Errorf("new YAML rule %q must be a rate rule", rule.ID)
	}
	if rule.GroupBy != "" && rule.GroupBy != "ip" {
		return nil, fmt.Errorf("new YAML rule %q must group by ip", rule.ID)
	}
	window, err := time.ParseDuration(rule.Window)
	if err != nil || window <= 0 || rule.Threshold < 1 {
		return nil, fmt.Errorf("new YAML rule %q has an invalid window or threshold", rule.ID)
	}
	actionID := ""
	for _, id := range sortedYAMLKeys(cfg.Actions) {
		if panelAction(cfg.Actions[id]) == rule.Action {
			actionID = id
			break
		}
	}
	if actionID == "" {
		return nil, fmt.Errorf("no existing YAML action matches %q", rule.Action)
	}
	source, exists := cfg.Sources[rule.LogSource]
	if !exists {
		return nil, fmt.Errorf("unknown source %q", rule.LogSource)
	}
	var eventID string
	for _, id := range sortedYAMLKeys(source.Events) {
		candidate := source.Events[id]
		if rule.PathRegex != "" && candidate.Parse.Fields["path"] != request.FieldString {
			continue
		}
		if rule.QueryRegex != "" && candidate.Parse.Fields["query"] != request.FieldString {
			continue
		}
		if len(rule.Statuses) > 0 && candidate.Parse.Fields["status"] != request.FieldInt {
			continue
		}
		if len(rule.Methods) > 0 && candidate.Parse.Fields["method"] != request.FieldString {
			continue
		}
		eventID = id
		break
	}
	if eventID == "" {
		return nil, fmt.Errorf("source %q has no event with fields required by rule %q", rule.LogSource, rule.ID)
	}
	conditions := make([]config.YAML09Condition, 0, 4)
	if rule.PathRegex != "" {
		conditions = append(conditions, config.YAML09Condition{Field: "path", Operator: "regex", Value: rule.PathRegex})
	}
	if rule.QueryRegex != "" {
		conditions = append(conditions, config.YAML09Condition{Field: "query", Operator: "regex", Value: rule.QueryRegex})
	}
	if len(rule.Statuses) > 0 {
		conditions = append(conditions, config.YAML09Condition{Field: "status", Operator: "in", Value: rule.Statuses})
	}
	if len(rule.Methods) > 0 {
		conditions = append(conditions, config.YAML09Condition{Field: "method", Operator: "in", Value: rule.Methods})
	}
	if len(conditions) == 0 {
		conditions = append(conditions, config.YAML09Condition{Field: "ip", Operator: "exists"})
	}
	blockDuration := time.Duration(0)
	permanent := rule.BlockDuration == "permanent"
	if rule.BlockDuration != "" && !permanent {
		blockDuration, err = time.ParseDuration(rule.BlockDuration)
		if err != nil || blockDuration <= 0 {
			return nil, fmt.Errorf("invalid block duration for rule %q", rule.ID)
		}
	}
	repeatMax := time.Duration(0)
	if rule.RepeatBlockMaxDuration != "" {
		repeatMax, err = time.ParseDuration(rule.RepeatBlockMaxDuration)
		if err != nil || repeatMax <= 0 {
			return nil, fmt.Errorf("invalid repeat block maximum for rule %q", rule.ID)
		}
	}
	value := map[string]any{
		"event": rule.LogSource + "." + eventID, "conditions": conditions, "window": window.String(),
		"threshold": rule.Threshold, "group_by": []string{"ip"}, "action": actionID,
	}
	if blockDuration > 0 {
		value["block_duration"] = blockDuration.String()
	}
	if permanent {
		value["block_permanent"] = true
	}
	if rule.RepeatBlockMultiplier > 1 {
		value["repeat_block_multiplier"] = rule.RepeatBlockMultiplier
	}
	if repeatMax > 0 {
		value["repeat_block_max_duration"] = repeatMax.String()
	}
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(encoded, &doc); err != nil || len(doc.Content) != 1 {
		return nil, fmt.Errorf("encode YAML rule %q", rule.ID)
	}
	return doc.Content[0], nil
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
	if patch.QueryRegex != nil && len(*patch.QueryRegex) > 4096 {
		return fmt.Errorf("query_regex for rule %q exceeds 4096 bytes", id)
	}
	if patch.QueryRegex != nil && *patch.QueryRegex != "" {
		if _, err := regexp.Compile(*patch.QueryRegex); err != nil {
			return fmt.Errorf("invalid query_regex for rule %q: %w", id, err)
		}
	}
	if patch.Statuses != nil {
		if len(*patch.Statuses) > 100 {
			return fmt.Errorf("too many statuses for rule %q", id)
		}
		for _, status := range *patch.Statuses {
			if status < 100 || status > 599 {
				return fmt.Errorf("invalid HTTP status %d for rule %q", status, id)
			}
		}
	}
	if patch.Methods != nil && len(*patch.Methods) > 64 {
		return fmt.Errorf("too many methods for rule %q", id)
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
	if patch.Action != nil && *patch.Action != config.RuleActionDryRun && *patch.Action != config.RuleActionSoftBlock && *patch.Action != config.RuleActionNFTables && *patch.Action != config.RuleActionIPTables {
		return fmt.Errorf("unsupported action %q for rule %q", *patch.Action, id)
	}
	if patch.BlockDuration != nil && *patch.BlockDuration != "" && *patch.BlockDuration != "permanent" {
		duration, err := time.ParseDuration(*patch.BlockDuration)
		if err != nil || duration <= 0 {
			return fmt.Errorf("invalid block duration for rule %q", id)
		}
	}
	if patch.RepeatBlockMultiplier != nil && (*patch.RepeatBlockMultiplier < 1 || *patch.RepeatBlockMultiplier > 100) {
		return fmt.Errorf("invalid repeat block multiplier for rule %q", id)
	}
	if patch.RepeatBlockMaxDuration != nil && *patch.RepeatBlockMaxDuration != "" {
		duration, err := time.ParseDuration(*patch.RepeatBlockMaxDuration)
		if err != nil || duration <= 0 {
			return fmt.Errorf("invalid repeat block maximum for rule %q", id)
		}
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
