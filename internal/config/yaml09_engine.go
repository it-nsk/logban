package config

import (
	"fmt"
	"sort"
	"time"

	"github.com/it-nsk/logban/internal/engine"
)

// BuildEngine converts a validated YAML 0.9 config into the
// standalone universal rule engine. It does not install or run the engine.
func (config *YAML09Config) BuildEngine() (*engine.Engine, error) {
	return config.BuildEngineWithOptions(engine.Options{})
}

// BuildEngineWithOptions compiles the validated rules with runtime
// clock options while keeping the YAML whitelist authoritative.
func (config *YAML09Config) BuildEngineWithOptions(options engine.Options) (*engine.Engine, error) {
	if config == nil {
		return nil, fmt.Errorf("YAML 0.9 config is nil")
	}
	ruleIDs := make([]string, 0, len(config.Rules))
	for ruleID := range config.Rules {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Strings(ruleIDs)
	rules := make([]engine.Rule, 0, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		configured := config.Rules[ruleID]
		conditions := make([]engine.Condition, 0, len(configured.Conditions))
		for _, condition := range configured.Conditions {
			value := condition.Value
			if values, ok := value.([]any); ok {
				value = append([]any(nil), values...)
			}
			conditions = append(conditions, engine.Condition{
				Field: condition.Field, Operator: condition.Operator, Value: value,
			})
		}
		action := config.Actions[configured.Action]
		blockDuration := time.Duration(0)
		var blockTCPPorts []uint16
		if action.Type == "challenge" {
			blockDuration = config.System.BlockDuration
		} else if action.Type == "firewall" && !configured.BlockPermanent {
			blockDuration = configured.BlockDuration
			if blockDuration == 0 {
				blockDuration = config.System.BlockDuration
			}
		}
		if action.Type == "firewall" {
			blockTCPPorts = append([]uint16(nil), config.System.BlockTCPPorts...)
		}
		rules = append(rules, engine.Rule{
			ID: ruleID, Event: configured.Event, Conditions: conditions,
			Window: configured.Window, Threshold: configured.Threshold,
			GroupBy: append([]string(nil), configured.GroupBy...), UniqueBy: configured.UniqueBy, Action: configured.Action,
			ActionType: action.Type, ActionBackend: action.Backend, DedupeFor: action.DedupeFor, BlockTCPPorts: blockTCPPorts,
			BlockDuration: blockDuration, BlockPermanent: configured.BlockPermanent,
			RepeatBlockMultiplier: configured.RepeatBlockMultiplier, RepeatBlockMaxDuration: configured.RepeatBlockMaxDuration,
		})
	}
	options.Whitelist = append(append([]string(nil), config.System.Whitelist...), options.Whitelist...)
	return engine.NewEngine(rules, options)
}
