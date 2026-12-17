package config

import (
	"fmt"
	"io"
	"math"
	"net/netip"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/hostpattern"
	"github.com/it-nsk/logban/internal/request"
	"gopkg.in/yaml.v3"
)

var yaml09IDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// YAML09Config is the validated, source-independent shape of the YAML 0.9
// document. It is intentionally separate from Config, which remains the JSON
// 0.8 runtime configuration until a later integration stage.
type YAML09Config struct {
	System    YAML09System            `yaml:"system"`
	SoftBlock *YAML09SoftBlock        `yaml:"soft_block,omitempty"`
	Sources   map[string]YAML09Source `yaml:"sources"`
	Rules     map[string]YAML09Rule   `yaml:"rules"`
	Actions   map[string]YAML09Action `yaml:"actions"`
}

type YAML09System struct {
	Database       string        `yaml:"database"`
	Whitelist      []string      `yaml:"whitelist"`
	RewriteHistory bool          `yaml:"rewrite_history"`
	ReleaseMissing bool          `yaml:"release_missing"`
	BlockDuration  time.Duration `yaml:"block_duration"`
	BlockTCPPorts  []uint16      `yaml:"block_tcp_ports,omitempty"`
}

type YAML09SoftBlock struct {
	CookieTTL time.Duration         `yaml:"cookie_ttl"`
	Sites     map[string]YAML09Site `yaml:"sites"`
}

type YAML09Site struct {
	Hosts      []string `yaml:"hosts"`
	LogSources []string `yaml:"log_sources"`
}

type YAML09Source struct {
	Type          string                 `yaml:"type"`
	Path          string                 `yaml:"path"`
	LogFormat     string                 `yaml:"log_format,omitempty"`
	Command       []string               `yaml:"command,omitempty"`
	StartPosition string                 `yaml:"start_position"`
	Journal       *YAML09Journal         `yaml:"journal,omitempty"`
	Events        map[string]YAML09Event `yaml:"events"`
}

type YAML09Journal struct {
	UID      string   `yaml:"uid,omitempty"`
	Units    []string `yaml:"units"`
	Commands []string `yaml:"commands,omitempty"`
}

type YAML09Event struct {
	Match string      `yaml:"match"`
	Parse YAML09Parse `yaml:"parse"`
}

type YAML09Parse struct {
	Timestamp YAML09Timestamp              `yaml:"timestamp"`
	IP        string                       `yaml:"ip,omitempty"`
	Fields    map[string]request.FieldType `yaml:"fields"`
}

type YAML09Timestamp struct {
	Type   string `yaml:"type"`
	Format string `yaml:"format,omitempty"`
}

type YAML09Rule struct {
	Event                  string            `yaml:"event"`
	Conditions             []YAML09Condition `yaml:"conditions"`
	Window                 time.Duration     `yaml:"window"`
	Threshold              int               `yaml:"threshold"`
	GroupBy                []string          `yaml:"group_by"`
	UniqueBy               string            `yaml:"unique_by,omitempty"`
	Action                 string            `yaml:"action"`
	BlockDuration          time.Duration     `yaml:"block_duration,omitempty"`
	BlockPermanent         bool              `yaml:"block_permanent,omitempty"`
	RepeatBlockMultiplier  int               `yaml:"repeat_block_multiplier,omitempty"`
	RepeatBlockMaxDuration time.Duration     `yaml:"repeat_block_max_duration,omitempty"`
}

type YAML09Condition struct {
	Field    string `yaml:"field"`
	Operator string `yaml:"operator"`
	Value    any    `yaml:"value,omitempty"`
}

type YAML09Action struct {
	Type      string        `yaml:"type"`
	DedupeFor time.Duration `yaml:"dedupe_for,omitempty"`
	Backend   string        `yaml:"backend,omitempty"`
}

type yaml09Raw struct {
	System    *yaml09RawSystem           `yaml:"system"`
	SoftBlock *yaml09RawSoftBlock        `yaml:"soft_block,omitempty"`
	Sources   map[string]yaml09RawSource `yaml:"sources"`
	Rules     map[string]yaml09RawRule   `yaml:"rules"`
	Actions   map[string]yaml09RawAction `yaml:"actions"`
}

type yaml09RawSystem struct {
	Database       string    `yaml:"database"`
	Whitelist      *[]string `yaml:"whitelist"`
	RewriteHistory *bool     `yaml:"rewrite_history"`
	ReleaseMissing *bool     `yaml:"release_missing"`
	BlockDuration  string    `yaml:"block_duration,omitempty"`
	BlockTCPPorts  []int     `yaml:"block_tcp_ports,omitempty"`
}

type yaml09RawSoftBlock struct {
	CookieTTL string                   `yaml:"cookie_ttl"`
	Sites     map[string]yaml09RawSite `yaml:"sites"`
}

type yaml09RawSite struct {
	Hosts      []string `yaml:"hosts"`
	LogSources []string `yaml:"log_sources"`
}

type yaml09RawSource struct {
	Type          string                    `yaml:"type"`
	Path          string                    `yaml:"path"`
	LogFormat     string                    `yaml:"log_format,omitempty"`
	Command       []string                  `yaml:"command,omitempty"`
	StartPosition string                    `yaml:"start_position,omitempty"`
	Journal       *yaml09RawJournal         `yaml:"journal,omitempty"`
	Events        map[string]yaml09RawEvent `yaml:"events"`
}

type yaml09RawJournal struct {
	UID      string   `yaml:"uid,omitempty"`
	Units    []string `yaml:"units"`
	Commands []string `yaml:"commands,omitempty"`
}

type yaml09RawEvent struct {
	Match string          `yaml:"match"`
	Parse *yaml09RawParse `yaml:"parse"`
}

type yaml09RawParse struct {
	Timestamp *yaml09RawTimestamp `yaml:"timestamp"`
	IP        string              `yaml:"ip,omitempty"`
	Fields    map[string]string   `yaml:"fields"`
}

type yaml09RawTimestamp struct {
	Type   string `yaml:"type"`
	Format string `yaml:"format,omitempty"`
}

type yaml09RawRule struct {
	Event                  string               `yaml:"event"`
	Conditions             []yaml09RawCondition `yaml:"conditions"`
	Window                 string               `yaml:"window"`
	Threshold              int                  `yaml:"threshold"`
	GroupBy                []string             `yaml:"group_by"`
	UniqueBy               string               `yaml:"unique_by,omitempty"`
	Action                 string               `yaml:"action"`
	BlockDuration          string               `yaml:"block_duration,omitempty"`
	RepeatBlockMultiplier  *int                 `yaml:"repeat_block_multiplier,omitempty"`
	RepeatBlockMaxDuration string               `yaml:"repeat_block_max_duration,omitempty"`
}

type yaml09RawCondition struct {
	Field    string
	Operator string
	Value    any
	HasValue bool
}

func (condition *yaml09RawCondition) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("condition must be a mapping")
	}
	seen := make(map[string]bool, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		keyNode, valueNode := node.Content[index], node.Content[index+1]
		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			return fmt.Errorf("condition keys must be strings")
		}
		key := keyNode.Value
		if seen[key] {
			return fmt.Errorf("condition repeats key %q", key)
		}
		seen[key] = true
		switch key {
		case "field", "operator":
			if valueNode.Kind != yaml.ScalarNode || valueNode.Tag != "!!str" {
				return fmt.Errorf("condition %s must be a string", key)
			}
			if key == "field" {
				condition.Field = valueNode.Value
			} else {
				condition.Operator = valueNode.Value
			}
		case "value":
			condition.HasValue = true
			if err := valueNode.Decode(&condition.Value); err != nil {
				return fmt.Errorf("decode condition value: %w", err)
			}
		default:
			return fmt.Errorf("unknown condition field %q", key)
		}
	}
	return nil
}

type yaml09RawAction struct {
	Type      string `yaml:"type"`
	DedupeFor string `yaml:"dedupe_for,omitempty"`
	Backend   string `yaml:"backend,omitempty"`
}

// DecodeYAML09 decodes and validates a YAML 0.9 configuration without touching
// runtime state. Unknown keys and additional YAML documents are rejected.
func DecodeYAML09(input io.Reader) (YAML09Config, error) {
	decoder := yaml.NewDecoder(input)
	decoder.KnownFields(true)
	var raw yaml09Raw
	if err := decoder.Decode(&raw); err != nil {
		return YAML09Config{}, fmt.Errorf("decode YAML 0.9 config: %w", err)
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("multiple YAML documents are not supported")
		}
		return YAML09Config{}, fmt.Errorf("decode YAML 0.9 config: %w", err)
	}
	return validateYAML09(raw)
}

func validateYAML09(raw yaml09Raw) (YAML09Config, error) {
	if raw.System == nil {
		return YAML09Config{}, fmt.Errorf("system is required")
	}
	system := raw.System
	if system.Database == "" || !filepath.IsAbs(system.Database) {
		return YAML09Config{}, fmt.Errorf("system.database must be an absolute path")
	}
	if system.Whitelist == nil {
		return YAML09Config{}, fmt.Errorf("system.whitelist is required (use [] when empty)")
	}
	if system.RewriteHistory == nil || system.ReleaseMissing == nil {
		return YAML09Config{}, fmt.Errorf("system.rewrite_history and system.release_missing are required booleans")
	}
	blockDuration := DefaultBlockDuration
	if system.BlockDuration != "" {
		duration, err := ParseDuration(system.BlockDuration)
		if err != nil {
			return YAML09Config{}, fmt.Errorf("system.block_duration must be between %s and %s", blockpolicy.MinDuration(), blockpolicy.MaxDuration())
		}
		blockDuration = duration
	}
	if err := blockpolicy.ValidateDuration(blockDuration); err != nil {
		return YAML09Config{}, fmt.Errorf("system.block_duration: %w", err)
	}
	blockTCPPorts := make([]uint16, 0, len(system.BlockTCPPorts))
	seenPorts := make(map[int]bool, len(system.BlockTCPPorts))
	for index, port := range system.BlockTCPPorts {
		if port < 1 || port > 65535 {
			return YAML09Config{}, fmt.Errorf("system.block_tcp_ports[%d] must be between 1 and 65535", index)
		}
		if seenPorts[port] {
			return YAML09Config{}, fmt.Errorf("system.block_tcp_ports contains duplicate port %d", port)
		}
		seenPorts[port] = true
		blockTCPPorts = append(blockTCPPorts, uint16(port))
	}
	sort.Slice(blockTCPPorts, func(i, j int) bool { return blockTCPPorts[i] < blockTCPPorts[j] })
	whitelist, err := canonicalYAML09Whitelist(*system.Whitelist)
	if err != nil {
		return YAML09Config{}, err
	}
	if len(raw.Sources) == 0 {
		return YAML09Config{}, fmt.Errorf("sources must contain at least one source")
	}
	if len(raw.Rules) == 0 {
		return YAML09Config{}, fmt.Errorf("rules must contain at least one rule")
	}
	if len(raw.Actions) == 0 {
		return YAML09Config{}, fmt.Errorf("actions must contain at least one action")
	}

	result := YAML09Config{
		System: YAML09System{
			Database: filepath.Clean(system.Database), Whitelist: whitelist,
			RewriteHistory: *system.RewriteHistory, ReleaseMissing: *system.ReleaseMissing,
			BlockDuration: blockDuration, BlockTCPPorts: blockTCPPorts,
		},
		Sources: make(map[string]YAML09Source, len(raw.Sources)),
		Rules:   make(map[string]YAML09Rule, len(raw.Rules)),
		Actions: make(map[string]YAML09Action, len(raw.Actions)),
	}
	allPaths := make(map[string]string)
	allEventIDs := make(map[string]string)
	sourceIDs := make([]string, 0, len(raw.Sources))
	for sourceID := range raw.Sources {
		sourceIDs = append(sourceIDs, sourceID)
	}
	sort.Strings(sourceIDs)
	for _, sourceID := range sourceIDs {
		source := raw.Sources[sourceID]
		if err := validateYAML09ID(sourceID); err != nil {
			return YAML09Config{}, fmt.Errorf("sources key %q: %w", sourceID, err)
		}
		if source.Type != "file" && source.Type != "journald" && source.Type != "pipe" {
			return YAML09Config{}, fmt.Errorf("sources[%q].type must be file, journald, or pipe", sourceID)
		}
		if source.LogFormat != "" {
			if source.Type != "file" || strings.ContainsAny(source.LogFormat, "\x00\r\n") {
				return YAML09Config{}, fmt.Errorf("sources[%q].log_format is only valid for a single-line file source", sourceID)
			}
		}
		if len(source.Events) == 0 {
			return YAML09Config{}, fmt.Errorf("sources[%q].events must contain at least one event", sourceID)
		}
		path := ""
		var command []string
		startPosition := source.StartPosition
		var journal *YAML09Journal
		if source.Type == "file" {
			if source.Journal != nil || len(source.Command) > 0 {
				return YAML09Config{}, fmt.Errorf("sources[%q]: journal and command are only valid for their source types", sourceID)
			}
			if source.Path == "" || !filepath.IsAbs(source.Path) {
				return YAML09Config{}, fmt.Errorf("sources[%q].path must be an absolute path", sourceID)
			}
			path = filepath.Clean(source.Path)
			if owner, exists := allPaths[path]; exists {
				return YAML09Config{}, fmt.Errorf("sources[%q] and sources[%q] use the same path %q", owner, sourceID, path)
			}
			allPaths[path] = sourceID
			if startPosition == "" {
				startPosition = "end"
			}
			if startPosition != "beginning" && startPosition != "end" {
				return YAML09Config{}, fmt.Errorf("sources[%q].start_position must be beginning or end", sourceID)
			}
		} else if source.Type == "journald" {
			if len(source.Command) > 0 {
				return YAML09Config{}, fmt.Errorf("sources[%q].command is only valid for pipe", sourceID)
			}
			if source.Path != "" || startPosition != "" {
				return YAML09Config{}, fmt.Errorf("sources[%q]: journald does not accept path or start_position", sourceID)
			}
			if source.Journal == nil || len(source.Journal.Units) == 0 {
				return YAML09Config{}, fmt.Errorf("sources[%q].journal.units must contain at least one trusted unit", sourceID)
			}
			if err := validateYAML09Journal(sourceID, *source.Journal); err != nil {
				return YAML09Config{}, err
			}
			journal = &YAML09Journal{UID: source.Journal.UID, Units: append([]string(nil), source.Journal.Units...), Commands: append([]string(nil), source.Journal.Commands...)}
		} else {
			if source.Path != "" || startPosition != "" || source.Journal != nil {
				return YAML09Config{}, fmt.Errorf("sources[%q]: pipe accepts command only, with no path, start_position, or journal", sourceID)
			}
			if len(source.Command) == 0 || strings.TrimSpace(source.Command[0]) == "" {
				return YAML09Config{}, fmt.Errorf("sources[%q].command must contain an executable as its first argument", sourceID)
			}
			for index, arg := range source.Command {
				if strings.ContainsRune(arg, '\x00') {
					return YAML09Config{}, fmt.Errorf("sources[%q].command[%d] contains NUL", sourceID, index)
				}
			}
			command = append([]string(nil), source.Command...)
		}
		events := make(map[string]YAML09Event, len(source.Events))
		eventIDs := make([]string, 0, len(source.Events))
		for eventID := range source.Events {
			eventIDs = append(eventIDs, eventID)
		}
		sort.Strings(eventIDs)
		for _, eventID := range eventIDs {
			event := source.Events[eventID]
			if err := validateYAML09ID(eventID); err != nil {
				return YAML09Config{}, fmt.Errorf("sources[%q].events key %q: %w", sourceID, eventID, err)
			}
			if owner, exists := allEventIDs[eventID]; exists {
				return YAML09Config{}, fmt.Errorf("event ID %q is already defined by sources[%q]; event IDs must be globally unique", eventID, owner)
			}
			allEventIDs[eventID] = sourceID
			parsed, err := validateYAML09Event(sourceID, eventID, event, source.Type == "journald")
			if err != nil {
				return YAML09Config{}, err
			}
			events[eventID] = parsed
		}
		result.Sources[sourceID] = YAML09Source{Type: source.Type, Path: path, LogFormat: source.LogFormat, Command: command, StartPosition: startPosition, Journal: journal, Events: events}
	}

	for actionID, action := range raw.Actions {
		if err := validateYAML09ID(actionID); err != nil {
			return YAML09Config{}, fmt.Errorf("actions key %q: %w", actionID, err)
		}
		parsed, err := validateYAML09Action(actionID, action)
		if err != nil {
			return YAML09Config{}, err
		}
		result.Actions[actionID] = parsed
	}

	if raw.SoftBlock != nil {
		softBlock, err := validateYAML09SoftBlock(*raw.SoftBlock, result.Sources)
		if err != nil {
			return YAML09Config{}, err
		}
		result.SoftBlock = &softBlock
	}

	for ruleID, rule := range raw.Rules {
		if err := validateYAML09ID(ruleID); err != nil {
			return YAML09Config{}, fmt.Errorf("rules key %q: %w", ruleID, err)
		}
		parsed, sourceID, err := validateYAML09Rule(ruleID, rule, result)
		if err != nil {
			return YAML09Config{}, err
		}
		if action := result.Actions[parsed.Action]; action.Type == "challenge" {
			if result.SoftBlock == nil {
				return YAML09Config{}, fmt.Errorf("rules[%q] uses challenge action without soft_block configuration", ruleID)
			}
			if !yaml09SiteHasSource(*result.SoftBlock, sourceID) {
				return YAML09Config{}, fmt.Errorf("rules[%q] challenge source %q is not assigned to a soft_block site", ruleID, sourceID)
			}
		}
		result.Rules[ruleID] = parsed
	}
	return result, nil
}

func validateYAML09Event(sourceID, eventID string, event yaml09RawEvent, journal bool) (YAML09Event, error) {
	if event.Match == "" {
		return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].match is required", sourceID, eventID)
	}
	if err := validateRegexSyntax(event.Match); err != nil {
		return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].match: %w", sourceID, eventID, err)
	}
	if event.Parse == nil || (!journal && event.Parse.Timestamp == nil) {
		return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse is required", sourceID, eventID)
	}
	if !journal && event.Parse.Timestamp.Type != "datetime" {
		return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse.timestamp.type must be datetime", sourceID, eventID)
	}
	if journal && event.Parse.Timestamp != nil {
		return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse.timestamp is supplied by journald and must be omitted", sourceID, eventID)
	}
	if !journal && event.Parse.Timestamp.Format != "" && strings.TrimSpace(event.Parse.Timestamp.Format) == "" {
		return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse.timestamp.format must not be blank", sourceID, eventID)
	}
	if event.Parse.IP != "" && event.Parse.IP != "ip" {
		return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse.ip must be %q when present", sourceID, eventID, "ip")
	}
	fields := make(map[string]request.FieldType, len(event.Parse.Fields))
	for name, rawType := range event.Parse.Fields {
		if err := validateYAML09ID(name); err != nil {
			return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse.fields key %q: %w", sourceID, eventID, name, err)
		}
		if name == "ip" || name == "timestamp" {
			return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse.fields[%q] is reserved", sourceID, eventID, name)
		}
		fieldType := request.FieldType(rawType)
		if !validYAML09FieldType(fieldType) {
			return YAML09Event{}, fmt.Errorf("sources[%q].events[%q].parse.fields[%q] has unsupported type %q", sourceID, eventID, name, rawType)
		}
		fields[name] = fieldType
	}
	return YAML09Event{
		Match: event.Match,
		Parse: YAML09Parse{
			Timestamp: func() YAML09Timestamp {
				if event.Parse.Timestamp == nil {
					return YAML09Timestamp{}
				}
				return YAML09Timestamp{Type: event.Parse.Timestamp.Type, Format: event.Parse.Timestamp.Format}
			}(),
			IP: event.Parse.IP, Fields: fields,
		},
	}, nil
}

func validateYAML09Journal(sourceID string, journal yaml09RawJournal) error {
	for i, unit := range journal.Units {
		if strings.TrimSpace(unit) == "" {
			return fmt.Errorf("sources[%q].journal.units[%d] must not be blank", sourceID, i)
		}
	}
	for i, command := range journal.Commands {
		if strings.TrimSpace(command) == "" {
			return fmt.Errorf("sources[%q].journal.commands[%d] must not be blank", sourceID, i)
		}
	}
	if journal.UID != "" {
		if _, err := strconv.ParseUint(journal.UID, 10, 32); err != nil {
			return fmt.Errorf("sources[%q].journal.uid must be a numeric UID", sourceID)
		}
	}
	return nil
}

func validateYAML09Rule(ruleID string, raw yaml09RawRule, config YAML09Config) (YAML09Rule, string, error) {
	parts := strings.Split(raw.Event, ".")
	if len(parts) != 2 || validateYAML09ID(parts[0]) != nil || validateYAML09ID(parts[1]) != nil {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q].event must reference source_id.event_id", ruleID)
	}
	source, exists := config.Sources[parts[0]]
	if !exists {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q] references unknown source %q", ruleID, parts[0])
	}
	event, exists := source.Events[parts[1]]
	if !exists {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q] references unknown event %q on source %q", ruleID, parts[1], parts[0])
	}
	window, err := ParseDuration(raw.Window)
	if err != nil || window <= 0 {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q].window must be a positive duration", ruleID)
	}
	if raw.Threshold < 1 {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q].threshold must be at least 1", ruleID)
	}
	if len(raw.GroupBy) != 1 || raw.GroupBy[0] != "ip" {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q].group_by must contain exactly [ip]", ruleID)
	}
	if raw.UniqueBy != "" {
		fieldType, ok := event.Parse.Fields[raw.UniqueBy]
		if !ok || (fieldType != request.FieldString && fieldType != request.FieldInt && fieldType != request.FieldBool) {
			return YAML09Rule{}, "", fmt.Errorf("rules[%q].unique_by must reference a string, int, or bool field in its event", ruleID)
		}
	}
	action, exists := config.Actions[raw.Action]
	if !exists {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q] references unknown action %q", ruleID, raw.Action)
	}
	blockDuration := time.Duration(0)
	blockPermanent := false
	if raw.BlockDuration == "permanent" {
		blockPermanent = true
	} else if raw.BlockDuration != "" {
		blockDuration, err = ParseDuration(raw.BlockDuration)
		if err != nil || blockDuration < time.Second {
			return YAML09Rule{}, "", fmt.Errorf("rules[%q].block_duration must be permanent or a positive duration", ruleID)
		}
	}
	repeatMultiplier := 1
	if raw.RepeatBlockMultiplier != nil {
		repeatMultiplier = *raw.RepeatBlockMultiplier
	}
	if repeatMultiplier < 1 || repeatMultiplier > 16 {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q].repeat_block_multiplier must be between 1 and 16", ruleID)
	}
	repeatMax := time.Duration(0)
	if raw.RepeatBlockMaxDuration != "" {
		repeatMax, err = ParseDuration(raw.RepeatBlockMaxDuration)
		if err != nil || repeatMax < time.Second {
			return YAML09Rule{}, "", fmt.Errorf("rules[%q].repeat_block_max_duration must be a positive duration", ruleID)
		}
	}
	usesFirewallPolicy := raw.BlockDuration != "" || raw.RepeatBlockMultiplier != nil || raw.RepeatBlockMaxDuration != ""
	if usesFirewallPolicy && action.Type != "firewall" {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q] firewall duration/escalation fields require a firewall action", ruleID)
	}
	if action.Type == "firewall" {
		if blockPermanent && action.Backend != "nftables" {
			return YAML09Rule{}, "", fmt.Errorf("rules[%q].block_duration permanent requires nftables", ruleID)
		}
		if repeatMultiplier > 1 && repeatMax == 0 {
			return YAML09Rule{}, "", fmt.Errorf("rules[%q].repeat_block_max_duration is required when repeat_block_multiplier is greater than 1", ruleID)
		}
		if action.Backend == "iptables" {
			effectiveDuration := config.System.BlockDuration
			if blockDuration > 0 {
				effectiveDuration = blockDuration
			}
			if effectiveDuration > IPSetMaxTimeout {
				return YAML09Rule{}, "", fmt.Errorf("rules[%q].block_duration exceeds iptables+ipset maximum %s; use nftables", ruleID, IPSetMaxTimeout)
			}
			if repeatMax > IPSetMaxTimeout {
				return YAML09Rule{}, "", fmt.Errorf("rules[%q].repeat_block_max_duration exceeds iptables+ipset maximum %s", ruleID, IPSetMaxTimeout)
			}
		}
	}
	if len(raw.Conditions) == 0 {
		return YAML09Rule{}, "", fmt.Errorf("rules[%q].conditions must contain at least one condition", ruleID)
	}
	fieldTypes := make(map[string]request.FieldType, len(event.Parse.Fields)+2)
	fieldTypes["timestamp"] = request.FieldDateTime
	if event.Parse.IP == "ip" {
		fieldTypes["ip"] = request.FieldIP
	}
	for field, fieldType := range event.Parse.Fields {
		fieldTypes[field] = fieldType
	}
	conditions := make([]YAML09Condition, 0, len(raw.Conditions))
	for index, condition := range raw.Conditions {
		parsed, err := validateYAML09Condition(ruleID, index, condition, fieldTypes)
		if err != nil {
			return YAML09Rule{}, "", err
		}
		conditions = append(conditions, parsed)
	}
	return YAML09Rule{
		Event: raw.Event, Conditions: conditions, Window: window, Threshold: raw.Threshold,
		GroupBy: append([]string(nil), raw.GroupBy...), UniqueBy: raw.UniqueBy, Action: raw.Action,
		BlockDuration: blockDuration, BlockPermanent: blockPermanent,
		RepeatBlockMultiplier: repeatMultiplier, RepeatBlockMaxDuration: repeatMax,
	}, parts[0], nil
}

func validateYAML09Condition(ruleID string, index int, raw yaml09RawCondition, fields map[string]request.FieldType) (YAML09Condition, error) {
	fieldType, exists := fields[raw.Field]
	if !exists || raw.Field == "" {
		return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d] references unknown event field %q", ruleID, index, raw.Field)
	}
	switch raw.Operator {
	case "exists":
		if raw.HasValue {
			return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d] exists operator must not have value", ruleID, index)
		}
		return YAML09Condition{Field: raw.Field, Operator: raw.Operator}, nil
	case "regex":
		if fieldType != request.FieldString {
			return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d] regex requires a string field", ruleID, index)
		}
		value, err := yaml09Scalar(raw.Value, request.FieldString)
		if err != nil {
			return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d].value: %w", ruleID, index, err)
		}
		pattern := value.(string)
		if err := validateRegexSyntax(pattern); err != nil {
			return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d].value: %w", ruleID, index, err)
		}
		return YAML09Condition{Field: raw.Field, Operator: raw.Operator, Value: pattern}, nil
	case "equals":
		value, err := yaml09Scalar(raw.Value, fieldType)
		if err != nil {
			return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d].value: %w", ruleID, index, err)
		}
		return YAML09Condition{Field: raw.Field, Operator: raw.Operator, Value: value}, nil
	case "in":
		valuesRaw, ok := raw.Value.([]any)
		if !raw.HasValue || !ok || len(valuesRaw) == 0 {
			return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d].value for in must be a non-empty list", ruleID, index)
		}
		values := make([]any, 0, len(valuesRaw))
		for valueIndex, valueRaw := range valuesRaw {
			value, err := yaml09Scalar(valueRaw, fieldType)
			if err != nil {
				return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d].value[%d]: %w", ruleID, index, valueIndex, err)
			}
			values = append(values, value)
		}
		return YAML09Condition{Field: raw.Field, Operator: raw.Operator, Value: values}, nil
	default:
		return YAML09Condition{}, fmt.Errorf("rules[%q].conditions[%d] has unsupported operator %q", ruleID, index, raw.Operator)
	}
}

func yaml09Scalar(raw any, fieldType request.FieldType) (any, error) {
	switch fieldType {
	case request.FieldString:
		value, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("expected a string value")
		}
		return value, nil
	case request.FieldInt:
		switch value := raw.(type) {
		case int:
			return int64(value), nil
		case int64:
			return value, nil
		case uint:
			if uint64(value) > math.MaxInt64 {
				return nil, fmt.Errorf("integer overflows int64")
			}
			return int64(value), nil
		case uint64:
			if value > math.MaxInt64 {
				return nil, fmt.Errorf("integer overflows int64")
			}
			return int64(value), nil
		default:
			return nil, fmt.Errorf("expected an integer value")
		}
	case request.FieldFloat:
		value, ok := raw.(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) {
			return nil, fmt.Errorf("expected a finite floating-point value")
		}
		return value, nil
	case request.FieldBool:
		value, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("expected a boolean value")
		}
		return value, nil
	case request.FieldIP:
		text, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("expected an IP string")
		}
		address, err := netip.ParseAddr(text)
		if err != nil || address.Zone() != "" {
			return nil, fmt.Errorf("invalid unzoned IP address %q", text)
		}
		return address, nil
	case request.FieldDateTime:
		switch value := raw.(type) {
		case time.Time:
			if value.IsZero() {
				return nil, fmt.Errorf("datetime must not be zero")
			}
			return value, nil
		case string:
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return nil, fmt.Errorf("invalid RFC3339 datetime %q", value)
			}
			return parsed, nil
		default:
			return nil, fmt.Errorf("expected an RFC3339 datetime")
		}
	default:
		return nil, fmt.Errorf("unsupported field type %q", fieldType)
	}
}

func validateYAML09Action(actionID string, raw yaml09RawAction) (YAML09Action, error) {
	result := YAML09Action{Type: raw.Type}
	switch raw.Type {
	case "void":
		if raw.DedupeFor == "" {
			return YAML09Action{}, fmt.Errorf("actions[%q].dedupe_for is required for void", actionID)
		}
		duration, err := ParseDuration(raw.DedupeFor)
		if err != nil || duration < time.Millisecond {
			return YAML09Action{}, fmt.Errorf("actions[%q].dedupe_for must be at least 1ms", actionID)
		}
		if raw.Backend != "" {
			return YAML09Action{}, fmt.Errorf("actions[%q].backend is only valid for firewall", actionID)
		}
		result.DedupeFor = duration
	case "challenge":
		if raw.DedupeFor != "" || raw.Backend != "" {
			return YAML09Action{}, fmt.Errorf("actions[%q] challenge does not accept dedupe_for or backend", actionID)
		}
	case "firewall":
		if raw.DedupeFor != "" {
			return YAML09Action{}, fmt.Errorf("actions[%q].dedupe_for is only valid for void", actionID)
		}
		if raw.Backend != "nftables" && raw.Backend != "iptables" {
			return YAML09Action{}, fmt.Errorf("actions[%q].backend must be nftables or iptables", actionID)
		}
		result.Backend = raw.Backend
	default:
		return YAML09Action{}, fmt.Errorf("actions[%q].type must be void, challenge, or firewall", actionID)
	}
	return result, nil
}

func validateYAML09SoftBlock(raw yaml09RawSoftBlock, sources map[string]YAML09Source) (YAML09SoftBlock, error) {
	if raw.CookieTTL == "" {
		return YAML09SoftBlock{}, fmt.Errorf("soft_block.cookie_ttl is required")
	}
	ttl, err := ParseDuration(raw.CookieTTL)
	if err != nil || ttl < time.Minute || ttl > 24*time.Hour {
		return YAML09SoftBlock{}, fmt.Errorf("soft_block.cookie_ttl must be between 1m and 24h")
	}
	if len(raw.Sites) == 0 || len(raw.Sites) > 32 {
		return YAML09SoftBlock{}, fmt.Errorf("soft_block.sites must contain between 1 and 32 sites")
	}
	result := YAML09SoftBlock{CookieTTL: ttl, Sites: make(map[string]YAML09Site, len(raw.Sites))}
	assignedSources := make(map[string]string)
	assignedHosts := make(map[string]string)
	for siteID, site := range raw.Sites {
		if err := validateYAML09ID(siteID); err != nil {
			return YAML09SoftBlock{}, fmt.Errorf("soft_block.sites key %q: %w", siteID, err)
		}
		if len(site.Hosts) == 0 || len(site.LogSources) == 0 {
			return YAML09SoftBlock{}, fmt.Errorf("soft_block.sites[%q] requires hosts and log_sources", siteID)
		}
		hostSeen, sourceSeen := map[string]bool{}, map[string]bool{}
		for _, host := range site.Hosts {
			if !hostpattern.Valid(host) {
				return YAML09SoftBlock{}, fmt.Errorf("soft_block.sites[%q] has invalid host %q", siteID, host)
			}
			if hostSeen[host] {
				return YAML09SoftBlock{}, fmt.Errorf("soft_block.sites[%q] repeats host %q", siteID, host)
			}
			for otherHost, owner := range assignedHosts {
				if owner != siteID && hostpattern.Overlap(host, otherHost) {
					return YAML09SoftBlock{}, fmt.Errorf("soft_block host patterns %q and %q overlap across sites", host, otherHost)
				}
			}
			hostSeen[host], assignedHosts[host] = true, siteID
		}
		for _, sourceID := range site.LogSources {
			if _, ok := sources[sourceID]; !ok {
				return YAML09SoftBlock{}, fmt.Errorf("soft_block.sites[%q] references unknown source %q", siteID, sourceID)
			}
			if sourceSeen[sourceID] {
				return YAML09SoftBlock{}, fmt.Errorf("soft_block.sites[%q] repeats source %q", siteID, sourceID)
			}
			if owner, exists := assignedSources[sourceID]; exists {
				return YAML09SoftBlock{}, fmt.Errorf("source %q is assigned to both soft_block sites %q and %q", sourceID, owner, siteID)
			}
			sourceSeen[sourceID], assignedSources[sourceID] = true, siteID
		}
		result.Sites[siteID] = YAML09Site{
			Hosts: append([]string(nil), site.Hosts...), LogSources: append([]string(nil), site.LogSources...),
		}
	}
	return result, nil
}

func yaml09SiteHasSource(soft YAML09SoftBlock, sourceID string) bool {
	for _, site := range soft.Sites {
		for _, source := range site.LogSources {
			if source == sourceID {
				return true
			}
		}
	}
	return false
}

func canonicalYAML09Whitelist(values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for index, value := range values {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, addressErr := netip.ParseAddr(value)
			if addressErr != nil || address.Zone() != "" {
				return nil, fmt.Errorf("system.whitelist[%d] must be an IP or CIDR", index)
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		prefix = prefix.Masked()
		if prefix.Addr().Zone() != "" {
			return nil, fmt.Errorf("system.whitelist[%d] must not contain a zoned IP", index)
		}
		value = prefix.String()
		if seen[value] {
			return nil, fmt.Errorf("system.whitelist repeats %q", value)
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result, nil
}

func validYAML09FieldType(fieldType request.FieldType) bool {
	switch fieldType {
	case request.FieldString, request.FieldInt, request.FieldFloat, request.FieldBool, request.FieldIP, request.FieldDateTime:
		return true
	default:
		return false
	}
}

func validateYAML09ID(id string) error {
	if !yaml09IDPattern.MatchString(id) {
		return fmt.Errorf("ID must match %q", yaml09IDPattern.String())
	}
	return nil
}

func validateRegexSyntax(pattern string) error {
	if _, err := syntax.Parse(pattern, syntax.Perl); err != nil {
		return fmt.Errorf("invalid regular expression: %w", err)
	}
	return nil
}
