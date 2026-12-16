package history

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/storage"
)

const universalRewritePlanVersion = "universal-rewrite-plan-v1"

// UniversalRewritePlanArtifact binds a dry-run plan to the exact YAML config,
// file contents, and active firewall leases used to produce it.
type UniversalRewritePlanArtifact struct {
	Version                 string                   `json:"version"`
	PlanID                  string                   `json:"plan_id"`
	ConfigFingerprint       string                   `json:"config_fingerprint"`
	SourceFingerprint       string                   `json:"source_fingerprint"`
	CurrentLeaseFingerprint string                   `json:"current_lease_fingerprint"`
	Inputs                  []UniversalSnapshotFile  `json:"inputs"`
	Snapshot                UniversalSnapshotSummary `json:"snapshot"`
	Plan                    UniversalRewritePlan     `json:"plan"`
}

type UniversalSnapshotSummary struct {
	Files      int64 `json:"files"`
	Lines      int64 `json:"lines"`
	Parsed     int64 `json:"parsed"`
	Ignored    int64 `json:"ignored"`
	Malformed  int64 `json:"malformed"`
	Detections int64 `json:"detections"`
}

type rewriteLeaseFingerprint struct {
	IP        string `json:"ip"`
	RuleID    string `json:"rule_id"`
	StartedMS int64  `json:"started_at_unix_ms"`
	ExpiresMS int64  `json:"expires_at_unix_ms"`
	Origin    string `json:"origin"`
}

type universalRewritePlanIdentity struct {
	Version                 string                   `json:"version"`
	ConfigFingerprint       string                   `json:"config_fingerprint"`
	SourceFingerprint       string                   `json:"source_fingerprint"`
	CurrentLeaseFingerprint string                   `json:"current_lease_fingerprint"`
	Snapshot                UniversalSnapshotSummary `json:"snapshot"`
	Plan                    UniversalRewritePlan     `json:"plan"`
}

// NewUniversalRewritePlanArtifact computes stable fingerprints and a plan ID.
// The ID changes when config, source contents, current leases, or plan changes.
func NewUniversalRewritePlanArtifact(cfg config.YAML09Config, snapshot UniversalSnapshotResult, current []storage.BlockRow, plan UniversalRewritePlan) (UniversalRewritePlanArtifact, error) {
	if !snapshot.Complete || !plan.Complete {
		return UniversalRewritePlanArtifact{}, fmt.Errorf("cannot create rewrite artifact from an incomplete snapshot")
	}
	configJSON, err := json.Marshal(cfg)
	if err != nil {
		return UniversalRewritePlanArtifact{}, fmt.Errorf("encode rewrite config fingerprint: %w", err)
	}
	configFingerprint := sha256Hex(configJSON)
	inputs := append([]UniversalSnapshotFile(nil), snapshot.Inputs...)
	sort.Slice(inputs, func(i, j int) bool {
		if inputs[i].SourceID != inputs[j].SourceID {
			return inputs[i].SourceID < inputs[j].SourceID
		}
		return inputs[i].Path < inputs[j].Path
	})
	sourceJSON, err := json.Marshal(inputs)
	if err != nil {
		return UniversalRewritePlanArtifact{}, fmt.Errorf("encode rewrite source fingerprint: %w", err)
	}
	sourceFingerprint := sha256Hex(sourceJSON)
	leases := make([]rewriteLeaseFingerprint, 0, len(current))
	for _, row := range current {
		if !row.IP.IsValid() {
			return UniversalRewritePlanArtifact{}, fmt.Errorf("current firewall lease has an invalid IP")
		}
		leases = append(leases, rewriteLeaseFingerprint{IP: row.IP.Unmap().String(), RuleID: row.RuleID, StartedMS: row.StartedAt.UnixMilli(), ExpiresMS: row.ExpiresAt.UnixMilli(), Origin: row.Origin})
	}
	sort.Slice(leases, func(i, j int) bool {
		a, b := leases[i], leases[j]
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.StartedMS != b.StartedMS {
			return a.StartedMS < b.StartedMS
		}
		if a.ExpiresMS != b.ExpiresMS {
			return a.ExpiresMS < b.ExpiresMS
		}
		return a.Origin < b.Origin
	})
	leaseJSON, err := json.Marshal(leases)
	if err != nil {
		return UniversalRewritePlanArtifact{}, fmt.Errorf("encode active lease fingerprint: %w", err)
	}
	leaseFingerprint := sha256Hex(leaseJSON)
	summary := UniversalSnapshotSummary{Files: snapshot.Files, Lines: snapshot.Lines, Parsed: snapshot.Parsed, Ignored: snapshot.Ignored, Malformed: snapshot.Malformed, Detections: snapshot.Detections}
	identityPlan := plan
	// as_of is recorded in the artifact but omitted from semantic identity: the
	// content/config/current-lease fingerprints and resulting targets define it.
	identityPlan.AsOf = time.Time{}
	identity := universalRewritePlanIdentity{Version: universalRewritePlanVersion, ConfigFingerprint: configFingerprint, SourceFingerprint: sourceFingerprint, CurrentLeaseFingerprint: leaseFingerprint, Snapshot: summary, Plan: identityPlan}
	identityJSON, err := json.Marshal(identity)
	if err != nil {
		return UniversalRewritePlanArtifact{}, fmt.Errorf("encode rewrite plan identity: %w", err)
	}
	return UniversalRewritePlanArtifact{
		Version: universalRewritePlanVersion, PlanID: sha256Hex(identityJSON),
		ConfigFingerprint: configFingerprint, SourceFingerprint: sourceFingerprint, CurrentLeaseFingerprint: leaseFingerprint,
		Inputs: inputs, Snapshot: summary, Plan: plan,
	}, nil
}

// WriteUniversalRewritePlanArtifact atomically writes a private JSON artifact.
func WriteUniversalRewritePlanArtifact(path string, artifact UniversalRewritePlanArtifact) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("rewrite plan output path must be absolute")
	}
	if artifact.Version != universalRewritePlanVersion || artifact.PlanID == "" {
		return fmt.Errorf("invalid rewrite plan artifact")
	}
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".logban-rewrite-plan-*.tmp")
	if err != nil {
		return fmt.Errorf("create rewrite plan temp file: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return fmt.Errorf("set rewrite plan permissions: %w", err)
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(artifact); err != nil {
		file.Close()
		return fmt.Errorf("encode rewrite plan artifact: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync rewrite plan artifact: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close rewrite plan artifact: %w", err)
	}
	if err := os.Link(tempPath, path); err != nil {
		return fmt.Errorf("publish rewrite plan artifact without replacement: %w", err)
	}
	if err := os.Remove(tempPath); err != nil {
		return fmt.Errorf("remove rewrite plan temporary link: %w", err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open rewrite plan directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync rewrite plan directory: %w", err)
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HistoricalFirewallLease is a final, still-unexpired target for the
// IP-keyed firewall lease table. Rule/backend attribution follows the first
// action that became active for an IP, matching live first-active behavior.
type HistoricalFirewallLease struct {
	IP        netip.Addr `json:"ip"`
	RuleID    string     `json:"rule_id"`
	ActionID  string     `json:"action_id"`
	Backend   string     `json:"backend"`
	SourceID  string     `json:"source_id"`
	StartedAt time.Time  `json:"started_at"`
	ExpiresAt time.Time  `json:"expires_at"`
}

// HistoricalChallengeLease targets the separate soft-block decision table.
// Challenge leases never collide with firewall leases for the same IP.
type HistoricalChallengeLease struct {
	SiteID    string     `json:"site_id"`
	RuleID    string     `json:"rule_id"`
	SourceID  string     `json:"source_id"`
	IP        netip.Addr `json:"ip"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
}

type HistoricalLeaseProjection struct {
	Firewall   []HistoricalFirewallLease  `json:"firewall"`
	Challenges []HistoricalChallengeLease `json:"challenges"`
}

type historicalChallengeKey struct {
	siteID, ruleID string
	ip             netip.Addr
}

// UniversalHistoricalLeaseProjector incrementally consumes sorted detections
// and retains only final candidates keyed by active-lease identity.
type UniversalHistoricalLeaseProjector struct {
	now           time.Time
	previousEvent time.Time
	firewall      map[netip.Addr]HistoricalFirewallLease
	challenges    map[historicalChallengeKey]HistoricalChallengeLease
	sourceSite    map[string]string
	count         int
}

func NewUniversalHistoricalLeaseProjector(cfg config.YAML09Config, now time.Time) (*UniversalHistoricalLeaseProjector, error) {
	if now.IsZero() {
		return nil, fmt.Errorf("projection as-of time is required")
	}
	projector := &UniversalHistoricalLeaseProjector{
		now: now, firewall: make(map[netip.Addr]HistoricalFirewallLease),
		challenges: make(map[historicalChallengeKey]HistoricalChallengeLease), sourceSite: make(map[string]string),
	}
	sourceSite := make(map[string]string)
	if cfg.SoftBlock != nil {
		for siteID, site := range cfg.SoftBlock.Sites {
			for _, sourceID := range site.LogSources {
				if previous, exists := sourceSite[sourceID]; exists && previous != siteID {
					return nil, fmt.Errorf("source %q belongs to multiple challenge sites", sourceID)
				}
				sourceSite[sourceID] = siteID
			}
		}
	}
	projector.sourceSite = sourceSite
	return projector, nil
}

// Add adds one detection in event-time order. Invalid or scoped addresses and
// void actions are ignored like their live action paths.
func (projector *UniversalHistoricalLeaseProjector) Add(detection engine.UniversalDetection) error {
	if detection.EventTimestamp.IsZero() {
		return fmt.Errorf("detection[%d] has no event timestamp", projector.count)
	}
	if !projector.previousEvent.IsZero() && detection.EventTimestamp.Before(projector.previousEvent) {
		return fmt.Errorf("detections are not sorted by event timestamp at index %d", projector.count)
	}
	projector.previousEvent = detection.EventTimestamp
	index := projector.count
	projector.count++
	if detection.ActionType == "void" {
		return nil
	}
	if detection.ActionType != "firewall" && detection.ActionType != "challenge" {
		return fmt.Errorf("detection[%d] has unsupported action type %q", index, detection.ActionType)
	}
	if !detection.GroupIP.IsValid() || detection.GroupIP.Zone() != "" {
		return nil
	}
	ip := detection.GroupIP.Unmap()
	var challengeKey historicalChallengeKey
	if detection.ActionType == "firewall" {
		if current, exists := projector.firewall[ip]; exists && current.ExpiresAt.After(detection.EventTimestamp) {
			return nil
		}
	} else {
		siteID := projector.sourceSite[detection.SourceID]
		if siteID == "" {
			return nil
		}
		challengeKey = historicalChallengeKey{siteID: siteID, ruleID: detection.RuleID, ip: ip}
		if current, exists := projector.challenges[challengeKey]; exists && current.ExpiresAt.After(detection.EventTimestamp) {
			if current.SourceID != detection.SourceID {
				return fmt.Errorf("active challenge key site=%q rule=%q ip=%s has conflicting source IDs %q and %q", siteID, detection.RuleID, ip, current.SourceID, detection.SourceID)
			}
			return nil
		}
	}
	if detection.RepeatBlockMultiplier > 1 {
		return fmt.Errorf("rule %q uses progressive block duration, which is not modeled in event-time history", detection.RuleID)
	}
	expires := time.Time{}
	if detection.BlockPermanent {
		expires = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	} else {
		if detection.BlockDuration <= 0 {
			return fmt.Errorf("rule %q has no positive lease duration", detection.RuleID)
		}
		expires = detection.EventTimestamp.Add(detection.BlockDuration)
	}
	if detection.ActionType == "firewall" {
		projector.firewall[ip] = HistoricalFirewallLease{
			IP: ip, RuleID: detection.RuleID, ActionID: detection.Action, Backend: detection.ActionBackend,
			SourceID: detection.SourceID, StartedAt: detection.EventTimestamp, ExpiresAt: expires,
		}
		return nil
	}
	projector.challenges[challengeKey] = HistoricalChallengeLease{SiteID: challengeKey.siteID, RuleID: detection.RuleID, SourceID: detection.SourceID, IP: ip, CreatedAt: detection.EventTimestamp, ExpiresAt: expires}
	return nil
}

func (projector *UniversalHistoricalLeaseProjector) Projection() HistoricalLeaseProjection {
	projection := HistoricalLeaseProjection{Firewall: []HistoricalFirewallLease{}, Challenges: []HistoricalChallengeLease{}}
	for _, lease := range projector.firewall {
		if lease.ExpiresAt.After(projector.now) {
			projection.Firewall = append(projection.Firewall, lease)
		}
	}
	for _, lease := range projector.challenges {
		if lease.ExpiresAt.After(projector.now) {
			projection.Challenges = append(projection.Challenges, lease)
		}
	}
	sort.Slice(projection.Firewall, func(i, j int) bool { return projection.Firewall[i].IP.Compare(projection.Firewall[j].IP) < 0 })
	sort.Slice(projection.Challenges, func(i, j int) bool {
		a, b := projection.Challenges[i], projection.Challenges[j]
		if a.SiteID != b.SiteID {
			return a.SiteID < b.SiteID
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return strings.Compare(a.IP.String(), b.IP.String()) < 0
	})
	return projection
}

// ProjectUniversalHistoricalLeases is the slice convenience wrapper around
// the bounded streaming projector.
func ProjectUniversalHistoricalLeases(detections []engine.UniversalDetection, cfg config.YAML09Config, now time.Time) (HistoricalLeaseProjection, error) {
	projector, err := NewUniversalHistoricalLeaseProjector(cfg, now)
	if err != nil {
		return HistoricalLeaseProjection{}, err
	}
	for _, detection := range detections {
		if err := projector.Add(detection); err != nil {
			return HistoricalLeaseProjection{}, err
		}
	}
	return projector.Projection(), nil
}

// UniversalRewritePlan is a dry-run comparison of firewall IP membership.
// Desired challenge targets are reported separately but are not compared or
// applied here; CAPTCHA leases use their own storage and lifecycle.
type UniversalRewritePlan struct {
	AsOf                   time.Time                  `json:"as_of,omitempty"`
	Complete               bool                       `json:"complete"`
	ReleaseMissing         bool                       `json:"release_missing"`
	DesiredFirewallIPs     []string                   `json:"desired_firewall_ips"`
	AddFirewallIPs         []string                   `json:"add_firewall_ips"`
	KeepFirewallIPs        []string                   `json:"keep_firewall_ips"`
	ReleaseFirewallIPs     []string                   `json:"release_firewall_ips"`
	DesiredFirewallLeases  []HistoricalFirewallLease  `json:"desired_firewall_leases"`
	DesiredChallengeLeases []HistoricalChallengeLease `json:"desired_challenge_leases"`
}

// PlanUniversalRewrite compares current firewall leases with detections from a
// complete or partial universal replay. Desired IPs are the union across every
// firewall rule, so one rule cannot release an IP still required by another.
// This function is pure: it never changes firewall or challenge storage.
func PlanUniversalRewrite(detections []engine.UniversalDetection, current []storage.BlockRow, complete, releaseMissing bool) (UniversalRewritePlan, error) {
	plan := UniversalRewritePlan{
		Complete: complete, ReleaseMissing: releaseMissing,
		DesiredFirewallIPs: []string{}, AddFirewallIPs: []string{},
		KeepFirewallIPs: []string{}, ReleaseFirewallIPs: []string{},
		DesiredFirewallLeases: []HistoricalFirewallLease{}, DesiredChallengeLeases: []HistoricalChallengeLease{},
	}
	desired := make(map[netip.Addr]struct{})
	for _, detection := range detections {
		if detection.ActionType != "firewall" {
			continue
		}
		if !detection.GroupIP.IsValid() {
			return plan, fmt.Errorf("firewall detection for rule %q has no valid IP", detection.RuleID)
		}
		desired[detection.GroupIP.Unmap()] = struct{}{}
	}
	existing := make(map[netip.Addr]struct{}, len(current))
	for _, lease := range current {
		if !lease.IP.IsValid() {
			return plan, fmt.Errorf("current firewall lease has no valid IP")
		}
		existing[lease.IP.Unmap()] = struct{}{}
	}
	for ip := range desired {
		plan.DesiredFirewallIPs = append(plan.DesiredFirewallIPs, ip.String())
		if _, ok := existing[ip]; ok {
			plan.KeepFirewallIPs = append(plan.KeepFirewallIPs, ip.String())
		} else {
			plan.AddFirewallIPs = append(plan.AddFirewallIPs, ip.String())
		}
	}
	if complete && releaseMissing {
		for ip := range existing {
			if _, ok := desired[ip]; !ok {
				plan.ReleaseFirewallIPs = append(plan.ReleaseFirewallIPs, ip.String())
			}
		}
	}
	sort.Strings(plan.DesiredFirewallIPs)
	sort.Strings(plan.AddFirewallIPs)
	sort.Strings(plan.KeepFirewallIPs)
	sort.Strings(plan.ReleaseFirewallIPs)
	return plan, nil
}
