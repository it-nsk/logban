package config

import (
	"fmt"

	"github.com/it-nsk/logban/internal/parser"
)

// CompileParser compiles the event definitions of a validated YAML 0.9 source
// into the standalone parser API. Time context is supplied per ParseRecord.
func (source YAML09Source) CompileParser(sourceID string) (*parser.YAML09SourceParser, error) {
	definitions := make(map[string]parser.YAML09EventDefinition, len(source.Events))
	for eventID, event := range source.Events {
		if event.Parse.Timestamp.Type != "datetime" {
			return nil, fmt.Errorf("source %q event %q has unsupported timestamp type %q", sourceID, eventID, event.Parse.Timestamp.Type)
		}
		definitions[eventID] = parser.YAML09EventDefinition{
			Match:           event.Match,
			TimestampFormat: event.Parse.Timestamp.Format,
			IP:              event.Parse.IP,
			Fields:          event.Parse.Fields,
		}
	}
	return parser.CompileYAML09Source(sourceID, definitions)
}

func (source YAML09Source) CompileJournalParser(sourceID string) (*parser.YAML09SourceParser, error) {
	if source.Type != "journald" || source.Journal == nil {
		return nil, fmt.Errorf("source %q is not a configured journald source", sourceID)
	}
	definitions := make(map[string]parser.YAML09EventDefinition, len(source.Events))
	for eventID, event := range source.Events {
		if event.Parse.Timestamp.Type != "" {
			return nil, fmt.Errorf("source %q event %q timestamp must come from journald", sourceID, eventID)
		}
		definitions[eventID] = parser.YAML09EventDefinition{Match: event.Match, IP: event.Parse.IP, Fields: event.Parse.Fields}
	}
	return parser.CompileYAML09JournalSource(sourceID, definitions, parser.YAML09JournalTrust{
		UID: source.Journal.UID, Units: source.Journal.Units, Commands: source.Journal.Commands,
	})
}
