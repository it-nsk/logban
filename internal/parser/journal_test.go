package parser

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSSHJournalFilter(t *testing.T) {
	entry := map[string]string{"_UID": "0", "_COMM": "sshd-session", "_SYSTEMD_UNIT": "sshd.service", "__REALTIME_TIMESTAMP": "1700000000000000", "MESSAGE": "Invalid user demo from 192.0.2.1 port 50000"}
	p, err := NewJournal(nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		b, _ := json.Marshal(entry)
		event, err := p.Parse(string(b))
		ok := err == nil
		if ok != want || ok && !event.Timestamp.Equal(time.Unix(1700000000, 0)) {
			t.Fatalf("unexpected result %v %v", event, ok)
		}
	}
	check(true)
	for key, value := range map[string]string{"_UID": "1000", "_COMM": "logger", "_SYSTEMD_UNIT": "other.service", "MESSAGE": "Accepted password for demo from 192.0.2.1", "__REALTIME_TIMESTAMP": "bad"} {
		original := entry[key]
		entry[key] = value
		check(false)
		entry[key] = original
	}
	entry["MESSAGE"] += "\nextra"
	check(false)
}

func TestJournalCustomService(t *testing.T) {
	var filters []JournalPattern
	if err := json.Unmarshal([]byte(`[{"units":["app.service"],"method":"APP","status":401,
		"events":[{"pattern":"^Denied (?P<ip>[0-9.]+)$","path":"/app/denied"}]}]`), &filters); err != nil {
		t.Fatal(err)
	}
	p, err := NewJournal(filters)
	if err != nil {
		t.Fatal(err)
	}
	line := `{"_SYSTEMD_UNIT":"app.service","MESSAGE":"Denied 192.0.2.1","__REALTIME_TIMESTAMP":"1700000000000000","SECRET":"omit"}`
	event, err := p.Parse(line)
	if err != nil || !event.FromJournal || event.Path != "/app/denied" || event.IP.String() != "192.0.2.1" || event.RawLine != "Denied 192.0.2.1" {
		t.Fatalf("unexpected event %v, %v", event, err)
	}
	filters[0].Events[0].Pattern = ".*"
	if _, err := NewJournal(filters); err == nil {
		t.Fatal("expected missing IP capture error")
	}
}
