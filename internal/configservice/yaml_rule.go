package configservice

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/it-nsk/logban/internal/config"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

type YAML09RulePatch struct {
	Event                  *string                   `json:"event,omitempty" yaml:"event,omitempty"`
	Conditions             *[]config.YAML09Condition `json:"conditions,omitempty" yaml:"conditions,omitempty"`
	Window                 *string                   `json:"window,omitempty" yaml:"window,omitempty"`
	Threshold              *int                      `json:"threshold,omitempty" yaml:"threshold,omitempty"`
	GroupBy                *[]string                 `json:"group_by,omitempty" yaml:"group_by,omitempty"`
	Action                 *string                   `json:"action,omitempty" yaml:"action,omitempty"`
	BlockDuration          *string                   `json:"block_duration,omitempty" yaml:"block_duration,omitempty"`
	BlockPermanent         *bool                     `json:"block_permanent,omitempty" yaml:"block_permanent,omitempty"`
	RepeatBlockMultiplier  *int                      `json:"repeat_block_multiplier,omitempty" yaml:"repeat_block_multiplier,omitempty"`
	RepeatBlockMaxDuration *string                   `json:"repeat_block_max_duration,omitempty" yaml:"repeat_block_max_duration,omitempty"`
}

type YAML09RuleUpdate struct {
	Revision string          `json:"revision"`
	Patch    YAML09RulePatch `json:"patch"`
}

// SaveYAML09Rule updates only the named rule's explicitly supplied fields.
// YAML is patched as a yaml.Node tree so unrelated comments and scalar styles
// survive the write.
func (s *Service) SaveYAML09Rule(ruleID string, update YAML09RuleUpdate) (YAMLPreview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := os.OpenFile(s.Path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return YAMLPreview{}, fmt.Errorf("config directory is not writable: %w", err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return YAMLPreview{}, ErrConflict
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)

	data, info, err := s.read()
	if err != nil {
		return YAMLPreview{}, err
	}
	if revision(data) != update.Revision {
		return YAMLPreview{}, ErrConflict
	}
	validated, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		return YAMLPreview{}, fmt.Errorf("invalid YAML 0.9 configuration: %w", err)
	}
	if _, ok := validated.Rules[ruleID]; !ok {
		return YAMLPreview{}, fmt.Errorf("unknown YAML rule %q", ruleID)
	}
	patched, err := patchYAML09Rule(data, ruleID, update.Patch)
	if err != nil {
		return YAMLPreview{}, err
	}
	if _, err := config.DecodeYAML09(bytes.NewReader(patched)); err != nil {
		return YAMLPreview{}, fmt.Errorf("invalid YAML 0.9 rule update: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".logban-config-*")
	if err != nil {
		return YAMLPreview{}, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return YAMLPreview{}, err
	}
	if stat, ok := info.Sys().(*unix.Stat_t); ok {
		if err := tmp.Chown(-1, int(stat.Gid)); err != nil {
			_ = tmp.Close()
			return YAMLPreview{}, err
		}
	}
	if _, err := tmp.Write(patched); err != nil {
		_ = tmp.Close()
		return YAMLPreview{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return YAMLPreview{}, err
	}
	if err := tmp.Close(); err != nil {
		return YAMLPreview{}, err
	}
	latest, _, err := s.read()
	if err != nil {
		return YAMLPreview{}, err
	}
	if revision(latest) != update.Revision {
		return YAMLPreview{}, ErrConflict
	}
	if err := os.Rename(tmpName, s.Path); err != nil {
		return YAMLPreview{}, err
	}
	dir, err := os.Open(filepath.Dir(s.Path))
	if err != nil {
		return YAMLPreview{}, err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return YAMLPreview{}, err
	}
	return previewFromYAML(patched)
}

func patchYAML09Rule(data []byte, ruleID string, patch YAML09RulePatch) ([]byte, error) {
	if patch.Event == nil && patch.Conditions == nil && patch.Window == nil && patch.Threshold == nil && patch.GroupBy == nil && patch.Action == nil && patch.BlockDuration == nil && patch.BlockPermanent == nil && patch.RepeatBlockMultiplier == nil && patch.RepeatBlockMaxDuration == nil {
		return nil, fmt.Errorf("YAML rule update must include at least one field")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("YAML 0.9 root must be a mapping")
	}
	root := document.Content[0]
	rules := mappingValue(root, "rules")
	if rules == nil || rules.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("YAML rules mapping is missing")
	}
	rule := mappingValue(rules, ruleID)
	if rule == nil || rule.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("unknown YAML rule %q", ruleID)
	}
	fields := []struct {
		name  string
		value any
		set   bool
	}{
		{"event", valueOf(patch.Event), patch.Event != nil},
		{"conditions", valueOf(patch.Conditions), patch.Conditions != nil},
		{"window", valueOf(patch.Window), patch.Window != nil},
		{"threshold", valueOf(patch.Threshold), patch.Threshold != nil},
		{"group_by", valueOf(patch.GroupBy), patch.GroupBy != nil},
		{"action", valueOf(patch.Action), patch.Action != nil},
		{"block_duration", valueOf(patch.BlockDuration), patch.BlockDuration != nil},
		{"block_permanent", valueOf(patch.BlockPermanent), patch.BlockPermanent != nil},
		{"repeat_block_multiplier", valueOf(patch.RepeatBlockMultiplier), patch.RepeatBlockMultiplier != nil},
		{"repeat_block_max_duration", valueOf(patch.RepeatBlockMaxDuration), patch.RepeatBlockMaxDuration != nil},
	}
	for _, field := range fields {
		if !field.set {
			continue
		}
		encoded, err := yaml.Marshal(field.value)
		if err != nil {
			return nil, err
		}
		var valueDoc yaml.Node
		if err := yaml.Unmarshal(encoded, &valueDoc); err != nil {
			return nil, err
		}
		if len(valueDoc.Content) != 1 {
			return nil, fmt.Errorf("could not encode rule field %q", field.name)
		}
		newValue := valueDoc.Content[0]
		if oldValue := mappingValue(rule, field.name); oldValue != nil {
			newValue.HeadComment = oldValue.HeadComment
			newValue.LineComment = oldValue.LineComment
			newValue.FootComment = oldValue.FootComment
		}
		setMappingValue(rule, field.name, newValue)
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func valueOf[T any](value *T) any {
	if value == nil {
		return nil
	}
	return *value
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func setMappingValue(node *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			node.Content[i+1] = value
			return
		}
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	node.Content = append(node.Content, keyNode, value)
}

func previewFromYAML(data []byte) (YAMLPreview, error) {
	// Route through the same bounded file reader and revision path by decoding
	// here, then callers receive a preview with the committed output revision.
	cfg, err := config.DecodeYAML09(bytes.NewReader(data))
	if err != nil {
		return YAMLPreview{}, err
	}
	return summarizeYAML09(data, cfg), nil
}
