package config

import (
	"fmt"
	"sort"

	"github.com/it-nsk/logban/internal/engine"
)

// BuildUniversalEngine converts a validated YAML 0.9 config into the
// standalone universal rule engine. It does not install or run the engine.
func (config *YAML09Config) BuildUniversalEngine() (*engine.UniversalEngine, error) {
	if config == nil {
		return nil, fmt.Errorf("YAML 0.9 config is nil")
	}
	ruleIDs := make([]string, 0, len(config.Rules))
	for ruleID := range config.Rules {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Strings(ruleIDs)
	rules := make([]engine.UniversalRule, 0, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		configured := config.Rules[ruleID]
		conditions := make([]engine.UniversalCondition, 0, len(configured.Conditions))
		for _, condition := range configured.Conditions {
			value := condition.Value
			if values, ok := value.([]any); ok {
				value = append([]any(nil), values...)
			}
			conditions = append(conditions, engine.UniversalCondition{
				Field: condition.Field, Operator: condition.Operator, Value: value,
			})
		}
		rules = append(rules, engine.UniversalRule{
			ID: ruleID, Event: configured.Event, Conditions: conditions,
			Window: configured.Window, Threshold: configured.Threshold,
			GroupBy: append([]string(nil), configured.GroupBy...), Action: configured.Action,
			ActionType: config.Actions[configured.Action].Type,
		})
	}
	return engine.NewUniversalEngine(rules, engine.UniversalOptions{Whitelist: append([]string(nil), config.System.Whitelist...)})
}
