package parser

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/request"
)

var (
	nginxErrorTimeRE  = regexp.MustCompile(`^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})`)
	nginxErrorIPRE    = regexp.MustCompile(`client: ([0-9a-fA-F:.]+)`)
	sshTimeRE         = regexp.MustCompile(`^([A-Z][a-z]{2})\s+([ 0-9][0-9])\s+([0-9]{2}:[0-9]{2}:[0-9]{2})`)
	securityISOTimeRE = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+)`)
	sshProgramRE      = regexp.MustCompile(`^[ \t]+(?:\S+[ \t]+)?sshd(?:-session|-auth)?(?:\[[0-9]+\])?:[ \t]*`)
	sshIPRE           = regexp.MustCompile(`\bfrom ([0-9a-fA-F:.]+)(?:\s|$)`)
	sshRhostIPRE      = regexp.MustCompile(`\brhost=([0-9a-fA-F:.]+)(?:\s|$)`)
	netfilterIPRE     = regexp.MustCompile(`\bSRC=([0-9a-fA-F:.]+)\b`)
	netfilterPortRE   = regexp.MustCompile(`\bDPT=([0-9]{1,5})\b`)
	netfilterProtoRE  = regexp.MustCompile(`\bPROTO=([A-Za-z0-9]+)\b`)
)

type nginxErrorParser struct{ location *time.Location }

func (parser nginxErrorParser) Parse(line string) (request.LegacyEvent, error) {
	timeMatch := nginxErrorTimeRE.FindStringSubmatch(line)
	ipMatch := nginxErrorIPRE.FindStringSubmatch(line)
	if timeMatch == nil || ipMatch == nil {
		return request.LegacyEvent{}, fmt.Errorf("parse nginx error: expected timestamp and client IP")
	}
	location := parser.location
	if location == nil {
		location = time.Local
	}
	timestamp, err := time.ParseInLocation("2006/01/02 15:04:05", timeMatch[1], location)
	if err != nil {
		return request.LegacyEvent{}, fmt.Errorf("parse nginx error timestamp: %w", err)
	}
	ip, err := netip.ParseAddr(ipMatch[1])
	if err != nil {
		return request.LegacyEvent{}, fmt.Errorf("parse nginx error IP %q: %w", ipMatch[1], err)
	}
	path := "/nginx/error"
	lower := strings.ToLower(line)
	if strings.Contains(lower, "password mismatch") || strings.Contains(lower, "authentication failed") || strings.Contains(lower, "auth failed") {
		path = "/auth/basic/failure"
	}
	return request.LegacyEvent{Timestamp: timestamp, IP: ip, Method: "NGINX_ERROR", Path: path, Protocol: "-", Status: 500, UserAgent: line}, nil
}

type syslogSSHDParser struct {
	location *time.Location
	year     int
}

// HasSyslogTimestamp accepts the timestamp formats supported by the security parsers.
func HasSyslogTimestamp(line string) bool {
	_, err := parseSecuritySyslogTimestamp(line, nil, 0)
	return err == nil
}

func openSSHSyslogMessage(line string) (string, bool) {
	header := securityISOTimeRE.FindStringIndex(line)
	if header == nil {
		header = sshTimeRE.FindStringIndex(line)
	}
	if header == nil {
		return "", false
	}
	rest := line[header[1]:]
	program := sshProgramRE.FindStringIndex(rest)
	if program == nil {
		return "", false
	}
	return rest[program[1]:], true
}

// IsOpenSSHSyslogRecord recognizes OpenSSH records regardless of their outcome.
func IsOpenSSHSyslogRecord(line string) bool {
	_, ok := openSSHSyslogMessage(line)
	return ok && HasSyslogTimestamp(line)
}

func (parser syslogSSHDParser) Parse(line string) (request.LegacyEvent, error) {
	message, ok := openSSHSyslogMessage(line)
	if !ok {
		return request.LegacyEvent{}, fmt.Errorf("%w: expected an OpenSSH syslog record", ErrIgnored)
	}
	lower := strings.ToLower(message)
	ipMatch := sshIPRE.FindStringSubmatch(message)
	if ipMatch == nil && strings.Contains(lower, "authentication failure") {
		ipMatch = sshRhostIPRE.FindStringSubmatch(message)
	}
	path := ""
	switch {
	case strings.HasPrefix(lower, "error: maximum authentication attempts exceeded for ") || strings.HasPrefix(lower, "maximum authentication attempts exceeded for "):
		// Classify the limit before a possible "invalid user" in the same record.
		path = "/ssh/max-attempts"
	case strings.Contains(lower, "invalid user") && ipMatch != nil:
		path = "/ssh/invalid-user"
	case strings.Contains(lower, "failed password"), strings.Contains(lower, "failed publickey"), strings.Contains(lower, "authentication failure"):
		path = "/ssh/failed"
	case strings.Contains(lower, "invalid user"):
		return request.LegacyEvent{}, fmt.Errorf("%w: duplicate SSH invalid-user record without remote address", ErrIgnored)
	default:
		return request.LegacyEvent{}, fmt.Errorf("%w: non-failed SSH authentication record", ErrIgnored)
	}
	if ipMatch == nil {
		return request.LegacyEvent{}, fmt.Errorf("parse ssh auth: expected syslog timestamp and remote IP")
	}
	timestamp, err := parseSecuritySyslogTimestamp(line, parser.location, parser.year)
	if err != nil {
		return request.LegacyEvent{}, fmt.Errorf("parse ssh auth timestamp: %w", err)
	}
	ip, err := netip.ParseAddr(ipMatch[1])
	if err != nil {
		return request.LegacyEvent{}, fmt.Errorf("parse ssh auth IP %q: %w", ipMatch[1], err)
	}
	return request.LegacyEvent{Timestamp: timestamp, IP: ip, Method: "SSH", Path: path, Protocol: "-", Status: 401, UserAgent: line}, nil
}

type netfilterLogParser struct {
	location *time.Location
	year     int
}

func (parser netfilterLogParser) Parse(line string) (request.LegacyEvent, error) {
	ipMatch, portMatch, protoMatch := netfilterIPRE.FindStringSubmatch(line), netfilterPortRE.FindStringSubmatch(line), netfilterProtoRE.FindStringSubmatch(line)
	if ipMatch == nil && portMatch == nil && protoMatch == nil {
		return request.LegacyEvent{}, fmt.Errorf("%w: non-netfilter kernel record", ErrIgnored)
	}
	if ipMatch == nil || portMatch == nil || protoMatch == nil {
		return request.LegacyEvent{}, fmt.Errorf("parse netfilter log: expected SRC, DPT, and PROTO")
	}
	ip, err := netip.ParseAddr(ipMatch[1])
	if err != nil {
		return request.LegacyEvent{}, fmt.Errorf("parse netfilter source IP %q: %w", ipMatch[1], err)
	}
	if _, err := strconv.Atoi(portMatch[1]); err != nil {
		return request.LegacyEvent{}, fmt.Errorf("parse netfilter destination port %q: %w", portMatch[1], err)
	}
	timestamp, err := parseSecuritySyslogTimestamp(line, parser.location, parser.year)
	if err != nil {
		return request.LegacyEvent{}, err
	}
	proto := strings.ToLower(protoMatch[1])
	return request.LegacyEvent{Timestamp: timestamp, IP: ip, Method: "NETFILTER", Path: "/port/" + proto + "/" + portMatch[1], Protocol: proto, Status: 403, UserAgent: line}, nil
}

func parseSecuritySyslogTimestamp(line string, location *time.Location, year int) (time.Time, error) {
	if match := securityISOTimeRE.FindStringSubmatch(line); match != nil {
		timestamp, err := time.Parse(time.RFC3339Nano, match[1])
		if err != nil {
			return time.Time{}, fmt.Errorf("parse security ISO timestamp: %w", err)
		}
		return timestamp, nil
	}
	timeMatch := sshTimeRE.FindStringSubmatch(line)
	if timeMatch == nil {
		return time.Time{}, fmt.Errorf("parse security log timestamp: expected syslog timestamp")
	}
	if location == nil {
		location = time.Local
	}
	if year == 0 {
		year = time.Now().Year()
	}
	timestamp, err := time.ParseInLocation("2006 Jan 2 15:04:05", fmt.Sprintf("%d %s %s %s", year, timeMatch[1], strings.TrimSpace(timeMatch[2]), timeMatch[3]), location)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse security log timestamp: %w", err)
	}
	return timestamp, nil
}
