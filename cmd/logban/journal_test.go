package main

import (
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/parser"
	"github.com/it-nsk/logban/internal/request"
)

func TestJournalStarterRules(t *testing.T) {
	rules := starterLogRules(map[string]checkedLogSource{"journal": {discoveredLog: discoveredLog{Format: parser.FormatJournal}}})
	if len(rules) != 4 {
		t.Fatal(rules)
	}
	p, _ := parser.New(parser.FormatJournal, "")
	for i, r := range rules {
		msg := []string{"Failed password for demo", "Invalid user demo", "Failed publickey for demo", "error: maximum authentication attempts exceeded for invalid user demo"}[i]
		e, err := p.Parse(`{"__REALTIME_TIMESTAMP":"1767261600000000","_UID":"0","_COMM":"sshd","_SYSTEMD_UNIT":"ssh.service","MESSAGE":"` + msg + ` from 192.0.2.1 port 50000"}`)
		if err != nil {
			t.Fatal(err)
		}
		w, err := time.ParseDuration(r.Window)
		if err != nil || r.Action != "dry_run" || !r.Enabled || r.Threshold != []int{5, 3, 15, 2}[i] || w != []time.Duration{time.Minute, time.Minute, 10 * time.Minute, 5 * time.Minute}[i] {
			t.Fatal(r)
		}
		eng, err := engine.NewLegacyEngine([]engine.LegacyRule{{ID: r.ID, Type: r.Type, LogSource: r.LogSource, PathRegex: r.PathRegex, Window: w, Threshold: r.Threshold, GroupBy: engine.GroupField(r.GroupBy)}})
		if err != nil {
			t.Fatal(err)
		}
		for n := 1; n <= r.Threshold; n++ {
			evaluations, matched, err := eng.ProcessWithMatch(e)
			if err != nil || !matched || len(evaluations) != 1 || evaluations[0].Violated != (n == r.Threshold) {
				t.Fatal(r.ID, n, err, evaluations)
			}
			e.Timestamp = e.Timestamp.Add(time.Second)
		}
	}
}

func TestJournalApplicationMethod(t *testing.T) {
	eng, err := engine.NewLegacyEngine([]engine.LegacyRule{{ID: "demo", Type: "rate", GroupBy: "ip",
		PathRegex: "^/app/denied$", Window: time.Minute, Threshold: 1}})
	if err != nil {
		t.Fatal(err)
	}
	event := request.LegacyEvent{Path: "/app/denied", Method: "APP"}
	if eng.Matches(event) {
		t.Fatal("unexpected method accepted for HTTP source")
	}
	event.FromJournal = true
	if !eng.Matches(event) {
		t.Fatal("configured journal event ignored")
	}
}
