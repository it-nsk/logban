package history

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/request"
)

func snapshotConfig(sourceType string) config.YAML09Config {
	fields := map[string]request.FieldType{"path": request.FieldString}
	source := func(path string) config.YAML09Source {
		return config.YAML09Source{Type: sourceType, Path: path, Events: map[string]config.YAML09Event{
			"access": {Match: `^(?P<timestamp>\S+) (?P<ip>\S+) (?P<path>\S+)$`, Parse: config.YAML09Parse{
				Timestamp: config.YAML09Timestamp{Type: "datetime", Format: "2006-01-02T15:04:05Z07:00"}, IP: "ip", Fields: fields,
			}},
		}}
	}
	return config.YAML09Config{
		System:  config.YAML09System{Database: "/tmp/snapshot-live.sqlite"},
		Sources: map[string]config.YAML09Source{"alpha": source("/unused/alpha.log"), "beta": source("/unused/beta.log")},
		Rules: map[string]config.YAML09Rule{
			"alpha_rule": {Event: "alpha.access", Conditions: []config.YAML09Condition{{Field: "path", Operator: "equals", Value: "/hit"}}, Window: time.Minute, Threshold: 1, GroupBy: []string{"ip"}, Action: "action"},
			"beta_rule":  {Event: "beta.access", Conditions: []config.YAML09Condition{{Field: "path", Operator: "equals", Value: "/hit"}}, Window: time.Minute, Threshold: 1, GroupBy: []string{"ip"}, Action: "action"},
		},
		Actions: map[string]config.YAML09Action{"action": {Type: "void", DedupeFor: time.Minute}},
	}
}

func TestReplayUniversalSnapshotMultiSourceForcedSpill(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "alpha.log")
	b := filepath.Join(root, "beta.log")
	if err := os.WriteFile(a, []byte("2024-01-01T00:00:02Z 192.0.2.1 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("2024-01-01T00:00:01Z 192.0.2.2 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var got []engine.UniversalDetection
	result, err := ReplayUniversalSnapshot(context.Background(), UniversalSnapshotOptions{
		YAMLConfig: snapshotConfig("file"), SourceFiles: map[string][]string{"alpha": {a}, "beta": {b}},
		AllowedRoots: []string{root}, Location: time.UTC, SortMemoryBytes: 1, MaxSortBytes: 1 << 20,
		Consume: func(_ context.Context, detection engine.UniversalDetection) error {
			got = append(got, detection)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Complete || result.Files != 2 || result.Parsed != 2 || result.Detections != 2 || len(got) != 2 {
		t.Fatalf("result=%+v detections=%+v", result, got)
	}
	if got[0].SourceID != "beta" || got[1].SourceID != "alpha" || !got[0].EventTimestamp.Before(got[1].EventTimestamp) {
		t.Fatalf("detections lost global source/time order: %+v", got)
	}
}

func TestReplayUniversalSnapshotFailsClosedForIncompleteInputs(t *testing.T) {
	root := t.TempDir()
	valid := filepath.Join(root, "alpha.log")
	if err := os.WriteFile(valid, []byte("2024-01-01T00:00:01Z 192.0.2.1 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	consume := func(context.Context, engine.UniversalDetection) error { return nil }
	tests := []struct {
		name  string
		cfg   config.YAML09Config
		files map[string][]string
		want  string
	}{
		{name: "missing source", cfg: snapshotConfig("file"), files: map[string][]string{"alpha": {valid}}, want: "cover every configured source"},
		{name: "unsupported source type", cfg: snapshotConfig("pipe"), files: map[string][]string{"alpha": {valid}, "beta": {valid + ".missing"}}, want: "only file sources"},
		{name: "missing file", cfg: snapshotConfig("file"), files: map[string][]string{"alpha": {valid}, "beta": {filepath.Join(root, "missing.log")}}, want: "resolve source"},
		{name: "parse failure", cfg: snapshotConfig("file"), files: map[string][]string{"alpha": {valid}, "beta": {filepath.Join(root, "bad.log")}}, want: "parse failure"},
	}
	bad := filepath.Join(root, "bad.log")
	if err := os.WriteFile(bad, []byte("not-a-date 192.0.2.3 /hit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tests[3].files["beta"] = []string{bad}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := ReplayUniversalSnapshot(context.Background(), UniversalSnapshotOptions{YAMLConfig: test.cfg, SourceFiles: test.files, AllowedRoots: []string{root}, Consume: consume})
			if err == nil || !strings.Contains(err.Error(), test.want) || result.Complete {
				t.Fatalf("result=%+v err=%v, want error containing %q", result, err, test.want)
			}
		})
	}
}
