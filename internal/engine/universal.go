package engine

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

var universalIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// UniversalCondition is one typed predicate. Multiple conditions on a rule
// are combined with AND semantics.
type UniversalCondition struct {
	Field    string
	Operator string
	Value    any
}

// UniversalRule is a source-independent rule for UniversalEvent records.
// Event uses the source_id.event_id identity carried by UniversalEvent.
type UniversalRule struct {
	ID         string
	Event      string
	Conditions []UniversalCondition
	Window     time.Duration
	Threshold  int
	GroupBy    []string
	Action     string
	ActionType string
}

type UniversalOptions struct {
	Whitelist []string
	LiveClock bool
}

type UniversalDetection struct {
	RuleID         string
	RuleRevision   string
	SourceID       string
	ParserID       string
	Action         string
	ActionType     string
	GroupIP        netip.Addr
	EventTimestamp time.Time
	Count          int
	Window         time.Duration
	Threshold      int
}

type UniversalEvaluation struct {
	RuleID    string
	GroupIP   netip.Addr
	Count     int
	Violated  bool
	Detection *UniversalDetection
}

type UniversalEngine struct {
	rules           []compiledUniversalRule
	whitelist       []netip.Prefix
	frontier        time.Time
	hasFrontier     bool
	liveClock       bool
	cleanupClock    time.Time
	hasCleanupClock bool
}

type compiledUniversalCondition struct {
	field    string
	operator string
	value    any
	values   []any
	pattern  *regexp.Regexp
}

type compiledUniversalRule struct {
	id         string
	revision   string
	sourceID   string
	parserID   string
	action     string
	actionType string
	window     time.Duration
	threshold  int
	conditions []compiledUniversalCondition
	groups     map[GroupKey]*timestampWindow
	expiry     expiryHeap
}

// NewUniversalEngine compiles rules for UniversalEvent without changing the
// legacy Engine API or its implicit HTTP method behavior.
func NewUniversalEngine(rules []UniversalRule, options UniversalOptions) (*UniversalEngine, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("at least one universal rule is required")
	}
	whitelist, err := parsePrefixes(options.Whitelist, "whitelist")
	if err != nil {
		return nil, err
	}
	result := &UniversalEngine{whitelist: whitelist, rules: make([]compiledUniversalRule, 0, len(rules)), liveClock: options.LiveClock}
	seen := make(map[string]bool, len(rules))
	for index, rule := range rules {
		if !validUniversalID(rule.ID) {
			return nil, fmt.Errorf("rule[%d].id must match %q", index, universalIDPattern.String())
		}
		if seen[rule.ID] {
			return nil, fmt.Errorf("rule[%d]: duplicate id %q", index, rule.ID)
		}
		seen[rule.ID] = true
		if !validUniversalID(rule.Action) {
			return nil, fmt.Errorf("rule[%q].action must match %q", rule.ID, universalIDPattern.String())
		}
		parts := strings.Split(rule.Event, ".")
		if len(parts) != 2 || !validUniversalID(parts[0]) || !validUniversalID(parts[1]) {
			return nil, fmt.Errorf("rule[%q].event must be source_id.event_id", rule.ID)
		}
		if rule.Window <= 0 {
			return nil, fmt.Errorf("rule[%q].window must be positive", rule.ID)
		}
		if rule.Threshold < 1 {
			return nil, fmt.Errorf("rule[%q].threshold must be at least 1", rule.ID)
		}
		if len(rule.GroupBy) != 1 || rule.GroupBy[0] != "ip" {
			return nil, fmt.Errorf("rule[%q].group_by must be exactly [ip]", rule.ID)
		}
		if len(rule.Conditions) == 0 {
			return nil, fmt.Errorf("rule[%q] requires at least one condition", rule.ID)
		}
		conditions := make([]compiledUniversalCondition, 0, len(rule.Conditions))
		for conditionIndex, condition := range rule.Conditions {
			compiled, compileErr := compileUniversalCondition(condition)
			if compileErr != nil {
				return nil, fmt.Errorf("rule[%q].conditions[%d]: %w", rule.ID, conditionIndex, compileErr)
			}
			conditions = append(conditions, compiled)
		}
		revision, revisionErr := universalRuleRevision(rule, parts[0], parts[1])
		if revisionErr != nil {
			return nil, fmt.Errorf("rule[%q] revision: %w", rule.ID, revisionErr)
		}
		result.rules = append(result.rules, compiledUniversalRule{
			id: rule.ID, revision: revision, sourceID: parts[0], parserID: parts[1], action: rule.Action, actionType: rule.ActionType,
			window: rule.Window, threshold: rule.Threshold, conditions: conditions,
			groups: make(map[GroupKey]*timestampWindow),
		})
	}
	return result, nil
}

func validUniversalID(value string) bool { return universalIDPattern.MatchString(value) }

func compileUniversalCondition(condition UniversalCondition) (compiledUniversalCondition, error) {
	if condition.Field == "" {
		return compiledUniversalCondition{}, fmt.Errorf("field is required")
	}
	compiled := compiledUniversalCondition{field: condition.Field, operator: condition.Operator}
	switch condition.Operator {
	case "exists":
		if condition.Value != nil {
			return compiledUniversalCondition{}, fmt.Errorf("exists does not accept a value")
		}
	case "regex":
		pattern, ok := condition.Value.(string)
		if !ok {
			return compiledUniversalCondition{}, fmt.Errorf("regex value must be a string")
		}
		var err error
		compiled.pattern, err = regexp.Compile(pattern)
		if err != nil {
			return compiledUniversalCondition{}, fmt.Errorf("invalid regex %q: %w", pattern, err)
		}
	case "equals":
		if !validUniversalScalar(condition.Value) {
			return compiledUniversalCondition{}, fmt.Errorf("equals value must be a supported scalar")
		}
		compiled.value = condition.Value
	case "in":
		values, ok := condition.Value.([]any)
		if !ok || len(values) == 0 {
			return compiledUniversalCondition{}, fmt.Errorf("in value must be a non-empty list")
		}
		valueType := request.FieldType("")
		for _, value := range values {
			if !validUniversalScalar(value) {
				return compiledUniversalCondition{}, fmt.Errorf("in values must be supported scalars")
			}
			currentType := universalFieldType(value)
			if valueType != "" && currentType != valueType {
				return compiledUniversalCondition{}, fmt.Errorf("in values must use one field type")
			}
			valueType = currentType
		}
		compiled.values = append([]any(nil), values...)
	default:
		return compiledUniversalCondition{}, fmt.Errorf("unsupported operator %q", condition.Operator)
	}
	return compiled, nil
}

func validUniversalScalar(value any) bool {
	switch value := value.(type) {
	case string, int64, bool:
		return true
	case float64:
		return !math.IsNaN(value) && !math.IsInf(value, 0)
	case netip.Addr:
		return value.IsValid() && value.Zone() == ""
	case time.Time:
		return !value.IsZero()
	default:
		return false
	}
}

// Process evaluates one event. matched reports source/event and condition
// matches, including whitelisted or no-IP records. Those records never enter
// a group window and cannot produce a detection.
func (engine *UniversalEngine) Process(event request.UniversalEvent) ([]UniversalEvaluation, bool, error) {
	if engine == nil {
		return nil, false, fmt.Errorf("universal engine is nil")
	}
	if err := event.Validate(); err != nil {
		return nil, false, err
	}
	if field, exists := event.Fields["response_origin"]; exists && field.Type == request.FieldString {
		origin := field.Value.(string)
		if origin == "challenge" || origin == "service" {
			return nil, false, nil
		}
	}
	matchingRules := make([]int, 0, len(engine.rules))
	matched := false
	for ruleIndex := range engine.rules {
		rule := &engine.rules[ruleIndex]
		if event.SourceID != rule.sourceID || event.ParserID != rule.parserID || !rule.matches(event) {
			continue
		}
		matched = true
		matchingRules = append(matchingRules, ruleIndex)
	}
	if event.IP != nil && engine.ignored(event.IP.Unmap()) {
		return nil, matched, nil
	}
	timestamp := event.Timestamp.UTC()
	if engine.hasFrontier && timestamp.Before(engine.frontier) {
		return nil, matched, fmt.Errorf("event timestamp %s is before the accepted event-time watermark", timestamp.Format(time.RFC3339Nano))
	}
	engine.frontier, engine.hasFrontier = timestamp, true
	engine.cleanup(timestamp)
	evaluations := make([]UniversalEvaluation, 0, len(matchingRules))
	for _, ruleIndex := range matchingRules {
		rule := &engine.rules[ruleIndex]
		if event.IP == nil {
			continue
		}
		address := event.IP.Unmap()
		key := GroupKey(address.String())
		window := rule.groups[key]
		if window == nil {
			window = &timestampWindow{key: key, expiryIndex: -1}
			rule.groups[key] = window
		}
		window.prune(timestamp.Add(-rule.window))
		window.append(timestamp)
		window.expiresAt = timestamp.Add(rule.window)
		if window.expiryIndex < 0 {
			heap.Push(&rule.expiry, window)
		} else {
			heap.Fix(&rule.expiry, window.expiryIndex)
		}
		count := window.len()
		violated := count >= rule.threshold
		evaluation := UniversalEvaluation{RuleID: rule.id, GroupIP: address, Count: count, Violated: violated}
		if violated {
			evaluation.Detection = &UniversalDetection{
				RuleID: rule.id, RuleRevision: rule.revision, SourceID: event.SourceID, ParserID: event.ParserID,
				Action: rule.action, ActionType: rule.actionType, GroupIP: address, EventTimestamp: event.Timestamp,
				Count: count, Window: rule.window, Threshold: rule.threshold,
			}
		}
		evaluations = append(evaluations, evaluation)
	}
	return evaluations, matched, nil
}

func (rule *compiledUniversalRule) matches(event request.UniversalEvent) bool {
	for _, condition := range rule.conditions {
		field, present := universalField(event, condition.field)
		if !condition.matches(field, present) {
			return false
		}
	}
	return true
}

func (condition compiledUniversalCondition) matches(field request.TypedField, present bool) bool {
	switch condition.operator {
	case "exists":
		return present
	case "regex":
		value, ok := field.Value.(string)
		return present && field.Type == request.FieldString && ok && condition.pattern.MatchString(value)
	case "equals":
		return present && field.Type == universalFieldType(condition.value) && universalValuesEqual(field.Value, condition.value)
	case "in":
		if !present {
			return false
		}
		for _, value := range condition.values {
			if field.Type == universalFieldType(value) && universalValuesEqual(field.Value, value) {
				return true
			}
		}
	}
	return false
}

func universalField(event request.UniversalEvent, name string) (request.TypedField, bool) {
	switch name {
	case "timestamp":
		return request.TypedField{Type: request.FieldDateTime, Value: event.Timestamp}, true
	case "ip":
		if event.IP == nil {
			return request.TypedField{}, false
		}
		return request.TypedField{Type: request.FieldIP, Value: *event.IP}, true
	default:
		field, exists := event.Fields[name]
		return field, exists
	}
}

func universalFieldType(value any) request.FieldType {
	switch value.(type) {
	case string:
		return request.FieldString
	case int64:
		return request.FieldInt
	case float64:
		return request.FieldFloat
	case bool:
		return request.FieldBool
	case netip.Addr:
		return request.FieldIP
	case time.Time:
		return request.FieldDateTime
	default:
		return ""
	}
}

func universalValuesEqual(left, right any) bool {
	if leftTime, ok := left.(time.Time); ok {
		rightTime, rightOK := right.(time.Time)
		return rightOK && leftTime.Equal(rightTime)
	}
	return left == right
}

func (engine *UniversalEngine) ignored(address netip.Addr) bool {
	for _, prefix := range engine.whitelist {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (engine *UniversalEngine) cleanup(frontier time.Time) {
	for ruleIndex := range engine.rules {
		rule := &engine.rules[ruleIndex]
		for rule.expiry.Len() > 0 && !rule.expiry[0].expiresAt.After(frontier) {
			window := heap.Pop(&rule.expiry).(*timestampWindow)
			delete(rule.groups, window.key)
			window.timestamps = nil
			window.values = nil
			window.head = 0
		}
	}
}

// AdvanceWallClock expires idle group windows when live-clock cleanup is
// enabled. It is a no-op for engines created without LiveClock.
func (engine *UniversalEngine) AdvanceWallClock(now time.Time) {
	if engine == nil || !engine.liveClock {
		return
	}
	now = now.UTC()
	if engine.hasCleanupClock && !now.After(engine.cleanupClock) {
		return
	}
	engine.cleanupClock, engine.hasCleanupClock = now, true
	engine.cleanup(now)
}

func universalRuleRevision(rule UniversalRule, sourceID, parserID string) (string, error) {
	canonical := struct {
		Version    string               `json:"version"`
		ID         string               `json:"id"`
		SourceID   string               `json:"source_id"`
		ParserID   string               `json:"parser_id"`
		Action     string               `json:"action"`
		ActionType string               `json:"action_type"`
		Conditions []UniversalCondition `json:"conditions"`
		WindowNS   int64                `json:"window_ns"`
		Threshold  int                  `json:"threshold"`
		GroupBy    []string             `json:"group_by"`
	}{
		Version: "universal-rule-v1", ID: rule.ID, SourceID: sourceID, ParserID: parserID,
		Action: rule.Action, ActionType: rule.ActionType, Conditions: append([]UniversalCondition(nil), rule.Conditions...),
		WindowNS: int64(rule.Window), Threshold: rule.Threshold, GroupBy: append([]string(nil), rule.GroupBy...),
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// RuleRevisions returns sorted deterministic hashes for analysis config IDs.
func (engine *UniversalEngine) RuleRevisions() []string {
	if engine == nil {
		return nil
	}
	revisions := make([]string, len(engine.rules))
	for index := range engine.rules {
		revisions[index] = engine.rules[index].revision
	}
	sort.Strings(revisions)
	return revisions
}
