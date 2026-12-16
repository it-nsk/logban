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
	identity := universalRewritePlanIdentity{Version: universalRewritePlanVersion, ConfigFingerprint: configFingerprint, SourceFingerprint: sourceFingerprint, CurrentLeaseFingerprint: leaseFingerprint, Snapshot: summary, Plan: plan}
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

// UniversalRewritePlan is a dry-run comparison of firewall IP membership.
// Challenge leases are intentionally absent: CAPTCHA completion and challenge
// expiry are managed independently from firewall release_missing.
type UniversalRewritePlan struct {
	Complete           bool     `json:"complete"`
	ReleaseMissing     bool     `json:"release_missing"`
	DesiredFirewallIPs []string `json:"desired_firewall_ips"`
	AddFirewallIPs     []string `json:"add_firewall_ips"`
	KeepFirewallIPs    []string `json:"keep_firewall_ips"`
	ReleaseFirewallIPs []string `json:"release_firewall_ips"`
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
