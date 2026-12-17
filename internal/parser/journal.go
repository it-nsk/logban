package parser

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

//go:embed presets/ssh.json
var journalDefaults []byte

// Match trusted journal metadata before interpreting any application text.
type JournalPattern struct {
	Units    []string `json:"units"`
	Commands []string `json:"commands,omitempty"`
	UID      string   `json:"uid,omitempty"`
	Method   string   `json:"method"`
	Status   int      `json:"status"`
	Events   []struct {
		Path    string `json:"path"`
		Pattern string `json:"pattern"`
	} `json:"events"`
}

type journalMatcher struct {
	filter JournalPattern
	path   string
	re     *regexp.Regexp
	ip     int
}

type journalParser []journalMatcher

func NewJournal(extra []JournalPattern) (Parser, error) {
	var defaults JournalPattern
	if err := json.Unmarshal(journalDefaults, &defaults); err != nil {
		return nil, err
	}
	var result journalParser
	for _, filter := range append([]JournalPattern{defaults}, extra...) {
		if len(filter.Units) == 0 || slices.Contains(filter.Units, "") || filter.Method == "" ||
			len(filter.Events) == 0 || filter.Status < 100 || filter.Status > 599 {
			return nil, fmt.Errorf("journal parser requires units, method, status (100–599) and events")
		}
		for _, event := range filter.Events {
			re, err := regexp.Compile(event.Pattern)
			if err != nil || re.SubexpIndex("ip") < 0 || !strings.HasPrefix(event.Path, "/") {
				return nil, fmt.Errorf("journal event requires a /path and valid pattern with named ip capture")
			}
			result = append(result, journalMatcher{filter, event.Path, re, re.SubexpIndex("ip")})
		}
	}
	return result, nil
}

func (p journalParser) Parse(line string) (request.LegacyEvent, error) {
	var record struct {
		Timestamp string `json:"__REALTIME_TIMESTAMP"`
		Message   string `json:"MESSAGE"`
		Comm      string `json:"_COMM"`
		Unit      string `json:"_SYSTEMD_UNIT"`
		UID       string `json:"_UID"`
	}
	// Binary, multi-valued and multiline messages cannot be single log records.
	if json.Unmarshal([]byte(line), &record) != nil || record.Message == "" ||
		strings.ContainsAny(record.Message, "\r\n\x00") || record.Unit == "logban.service" {
		return request.LegacyEvent{}, ErrIgnored
	}
	for _, m := range p {
		f := m.filter
		if !slices.Contains(f.Units, record.Unit) || (f.UID != "" && record.UID != f.UID) ||
			(len(f.Commands) != 0 && !slices.Contains(f.Commands, record.Comm)) {
			continue
		}
		match := m.re.FindStringSubmatch(record.Message)
		if match == nil {
			continue
		}
		ip, err := netip.ParseAddr(match[m.ip])
		us, timeErr := strconv.ParseInt(record.Timestamp, 10, 64)
		if err != nil || timeErr != nil || us <= 0 {
			return request.LegacyEvent{}, fmt.Errorf("invalid journal event timestamp or IP")
		}
		// First match wins. Retain only the matching message, never all journal fields.
		return request.LegacyEvent{Timestamp: time.UnixMicro(us).UTC(), IP: ip, Path: m.path,
			Method: f.Method, Status: f.Status, Protocol: "-", RawLine: record.Message, FromJournal: true}, nil
	}
	return request.LegacyEvent{}, ErrIgnored
}
