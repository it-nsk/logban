package configservice

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/it-nsk/logban/internal/config"
)

// YAMLPreview is a read-only, deliberately redacted view of a YAML 0.9
// configuration. In particular, source command argv and condition values are
// omitted because they can contain credentials or other sensitive material.
type YAMLPreview struct {
	Format           string              `json:"format"`
	Revision         string              `json:"revision"`
	Sources          []YAMLPreviewSource `json:"sources"`
	Rules            []YAMLPreviewRule   `json:"rules"`
	Actions          []YAMLPreviewAction `json:"actions"`
	WhitelistEntries int                 `json:"whitelist_entries"`
	SoftBlockSites   []string            `json:"soft_block_sites"`
}

type YAMLDocument struct {
	Revision string `json:"revision"`
	Content  string `json:"content"`
}

type YAMLDocumentUpdate struct {
	Revision          string `json:"revision"`
	Content           string `json:"content"`
	ConfirmRealBlocks bool   `json:"confirm_real_blocks,omitempty"`
}

func (s *Service) ReadYAMLDocument() (YAMLDocument, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, _, err := s.read()
	if err != nil {
		return YAMLDocument{}, err
	}
	if _, err := config.DecodeYAML09(bytes.NewReader(data)); err != nil {
		return YAMLDocument{}, fmt.Errorf("invalid YAML 0.9 configuration: %w", err)
	}
	return YAMLDocument{Revision: revision(data), Content: string(data)}, nil
}

func (s *Service) SaveYAMLDocument(update YAMLDocumentUpdate) (YAMLPreview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := acquireYAMLConfigLock(s.Path)
	if err != nil {
		return YAMLPreview{}, err
	}
	defer releaseYAMLConfigLock(lock)
	current, info, err := s.read()
	if err != nil {
		return YAMLPreview{}, err
	}
	if revision(current) != update.Revision {
		return YAMLPreview{}, ErrConflict
	}
	if len(update.Content) == 0 || len(update.Content) > 1<<20 {
		return YAMLPreview{}, fmt.Errorf("YAML configuration must be between 1 byte and 1 MiB")
	}
	currentConfig, err := config.DecodeYAML09(bytes.NewReader(current))
	if err != nil {
		return YAMLPreview{}, fmt.Errorf("invalid current YAML 0.9 configuration: %w", err)
	}
	newConfig, err := config.DecodeYAML09(bytes.NewBufferString(update.Content))
	if err != nil {
		return YAMLPreview{}, fmt.Errorf("invalid YAML 0.9 configuration: %w", err)
	}
	if !update.ConfirmRealBlocks && needsFirewallConfirmation(currentConfig, newConfig) {
		return YAMLPreview{}, ErrFirewallConfirmation
	}
	if err := s.writeYAML([]byte(update.Content), info, update.Revision); err != nil {
		return YAMLPreview{}, err
	}
	return previewFromYAML([]byte(update.Content))
}

func needsFirewallConfirmation(current, next config.YAML09Config) bool {
	for ruleID, rule := range next.Rules {
		action := next.Actions[rule.Action]
		if action.Type != "firewall" {
			continue
		}
		previous, exists := current.Rules[ruleID]
		if !exists {
			return true
		}
		oldAction := current.Actions[previous.Action]
		if oldAction.Type != "firewall" || oldAction.Backend != action.Backend {
			return true
		}
	}
	return false
}

type YAMLPreviewSource struct {
	ID            string   `json:"id"`
	Type          string   `json:"type"`
	Path          string   `json:"path,omitempty"`
	Events        []string `json:"events"`
	StartPosition string   `json:"start_position,omitempty"`
}

type YAMLPreviewRule struct {
	ID        string   `json:"id"`
	Event     string   `json:"event"`
	Action    string   `json:"action"`
	Window    string   `json:"window"`
	Threshold int      `json:"threshold"`
	GroupBy   []string `json:"group_by"`
}

type YAMLPreviewAction struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Backend string `json:"backend,omitempty"`
}

// PreviewYAML09 validates the complete file with the strict YAML 0.9 decoder
// and returns a safe summary suitable for a read-only configuration preview.
func (s *Service) PreviewYAML09() (YAMLPreview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, _, err := s.read()
	if err != nil {
		return YAMLPreview{}, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] == '{' || trimmed[0] == '[' {
		return YAMLPreview{}, fmt.Errorf("configuration is not YAML 0.9")
	}
	cfg, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		return YAMLPreview{}, fmt.Errorf("invalid YAML 0.9 configuration: %w", err)
	}
	return summarizeYAML09(data, cfg), nil
}

func summarizeYAML09(data []byte, cfg config.YAML09Config) YAMLPreview {
	preview := YAMLPreview{Format: "yaml09", Revision: revision(data), Sources: []YAMLPreviewSource{}, Rules: []YAMLPreviewRule{}, Actions: []YAMLPreviewAction{}, WhitelistEntries: len(cfg.System.Whitelist), SoftBlockSites: []string{}}
	for id, source := range cfg.Sources {
		eventIDs := make([]string, 0, len(source.Events))
		for eventID := range source.Events {
			eventIDs = append(eventIDs, eventID)
		}
		sort.Strings(eventIDs)
		preview.Sources = append(preview.Sources, YAMLPreviewSource{ID: id, Type: source.Type, Path: source.Path, Events: eventIDs, StartPosition: source.StartPosition})
	}
	sort.Slice(preview.Sources, func(i, j int) bool { return preview.Sources[i].ID < preview.Sources[j].ID })
	for id, rule := range cfg.Rules {
		preview.Rules = append(preview.Rules, YAMLPreviewRule{ID: id, Event: rule.Event, Action: rule.Action, Window: rule.Window.String(), Threshold: rule.Threshold, GroupBy: append([]string(nil), rule.GroupBy...)})
	}
	sort.Slice(preview.Rules, func(i, j int) bool { return preview.Rules[i].ID < preview.Rules[j].ID })
	for id, action := range cfg.Actions {
		preview.Actions = append(preview.Actions, YAMLPreviewAction{ID: id, Type: action.Type, Backend: action.Backend})
	}
	sort.Slice(preview.Actions, func(i, j int) bool { return preview.Actions[i].ID < preview.Actions[j].ID })
	if cfg.SoftBlock != nil {
		for id := range cfg.SoftBlock.Sites {
			preview.SoftBlockSites = append(preview.SoftBlockSites, id)
		}
		sort.Strings(preview.SoftBlockSites)
	}
	return preview
}

// IsYAML09 reports whether the file has the YAML 0.9 document form. It only
// identifies the format; callers that need to trust the document must also
// call PreviewYAML09, which performs strict validation.
func (s *Service) IsYAML09() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, _, err := s.read()
	if err != nil {
		return false, err
	}
	trimmed := strings.TrimSpace(string(data))
	return trimmed != "" && !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "["), nil
}
