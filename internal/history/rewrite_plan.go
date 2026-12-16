package history

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/storage"
)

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
