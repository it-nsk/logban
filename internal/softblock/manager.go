// Package softblock manages short-lived challenge decisions independently of
// the firewall block manager.
package softblock

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/engine"
	"github.com/it-nsk/logban/internal/softfeed"
	"github.com/it-nsk/logban/internal/storage"
)

type Outcome string

const (
	OutcomeCreated       Outcome = "created"
	OutcomeAlreadyActive Outcome = "already_active"
	OutcomeSkipped       Outcome = "skipped"
	OutcomeRevoked       Outcome = "revoked"
	OutcomeFailed        Outcome = "failed"
)

type Selector struct {
	SiteID, RuleID string
	IP             netip.Addr
}

type Manager struct {
	mu             sync.Mutex
	policy         *blockpolicy.Policy
	store          *storage.Store
	capacity       int
	active         map[storage.SoftBlockKey]storage.SoftBlockLease
	sourceSite     map[string]string
	ruleSource     map[string]string
	revision       uint64
	mode           string
	settings       config.SoftBlockConfig
	configRevision string
	changed        chan struct{}
}

func New(policy *blockpolicy.Policy, store *storage.Store, capacity int) (*Manager, error) {
	if policy == nil || store == nil {
		return nil, fmt.Errorf("soft-block manager requires policy and storage")
	}
	if capacity < 1 || capacity > 50000 {
		return nil, fmt.Errorf("soft-block capacity must be between 1 and 50000")
	}
	return &Manager{policy: policy, store: store, capacity: capacity, active: map[storage.SoftBlockKey]storage.SoftBlockLease{}, sourceSite: map[string]string{}, ruleSource: map[string]string{}, changed: make(chan struct{})}, nil
}

func (manager *Manager) Configure(cfg config.LegacyConfig) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.configureLocked(cfg)
}

func (manager *Manager) configureLocked(cfg config.LegacyConfig) error {
	rules := make(map[string]string)
	for _, rule := range cfg.Engine.Rules {
		if config.EffectiveRuleAction(cfg.BlockMode, rule) == config.RuleActionSoftBlock {
			rules[rule.ID] = rule.LogSource
		}
	}
	return manager.setSettings(cfg.BlockMode, cfg.SoftBlock, rules)
}

func (manager *Manager) setSettings(mode string, settings config.SoftBlockConfig, rules map[string]string) error {
	sources := make(map[string]string)
	for _, site := range settings.Sites {
		for _, source := range site.LogSources {
			if _, ok := sources[source]; ok && len(rules) > 0 {
				return fmt.Errorf("source %q belongs to multiple soft-block sites", source)
			}
			sources[source] = site.ID
		}
	}
	for id, source := range rules {
		if _, ok := sources[source]; !ok {
			return fmt.Errorf("rule %q uses source without soft-block site", id)
		}
	}
	manager.mode, manager.settings = mode, settings
	manager.sourceSite, manager.ruleSource = sources, rules
	return nil
}

// RestoreChallenges loads only site settings and rules that issue challenges.
func (manager *Manager) RestoreChallenges(ctx context.Context, cfg config.Config, now time.Time, isWhitelisted func(netip.Addr, string) bool) error {
	var settings config.SoftBlockConfig
	if cfg.SoftBlock != nil {
		settings.CookieTTL = cfg.SoftBlock.CookieTTL
		for id, site := range cfg.SoftBlock.Sites {
			settings.Sites = append(settings.Sites, config.SiteConfig{ID: id, Hosts: site.Hosts, LogSources: site.LogSources})
		}
	}
	rules := make(map[string]string)
	for id, rule := range cfg.Rules {
		if cfg.Actions[rule.Action].Type == "challenge" {
			source, _, _ := strings.Cut(rule.Event, ".")
			rules[id] = source
		}
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if err := manager.setSettings(config.BlockModeHybrid, settings, rules); err != nil {
		return err
	}
	return manager.restoreLocked(ctx, now, isWhitelisted)
}

func (manager *Manager) SetConfigRevision(revision string) error {
	if revision == "" || len(revision) > 128 {
		return fmt.Errorf("invalid config revision")
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.configRevision = revision
	manager.bumpRevisionLocked()
	return nil
}

// FeedSnapshot copies settings and leases under one lock, so readers never
// combine site/cookie settings from one revision with decisions from another.
func (manager *Manager) FeedSnapshot(epoch string, now time.Time) softfeed.Snapshot {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	snapshot := softfeed.Snapshot{Protocol: 1, Epoch: epoch, Revision: manager.revision, Mode: manager.mode, ConfigRevision: manager.configRevision, CookieTTL: manager.settings.CookieTTL.String(), Sites: []softfeed.Site{}, Decisions: []softfeed.Decision{}}
	if manager.settings.CookieTTL == 0 {
		snapshot.CookieTTL = ""
	}
	for _, site := range manager.settings.Sites {
		snapshot.Sites = append(snapshot.Sites, softfeed.Site{ID: site.ID, Hosts: append([]string(nil), site.Hosts...)})
	}
	for _, lease := range manager.active {
		if lease.ExpiresAt.After(now) {
			snapshot.Decisions = append(snapshot.Decisions, softfeed.Decision{SiteID: lease.SiteID, RuleID: lease.RuleID, SourceID: lease.SourceID, IP: lease.IP.String(), CreatedAt: lease.CreatedAt, ExpiresAt: lease.ExpiresAt})
		}
	}
	sort.Slice(snapshot.Sites, func(i, j int) bool { return snapshot.Sites[i].ID < snapshot.Sites[j].ID })
	sort.Slice(snapshot.Decisions, func(i, j int) bool {
		a, b := snapshot.Decisions[i], snapshot.Decisions[j]
		if a.SiteID != b.SiteID {
			return a.SiteID < b.SiteID
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.IP < b.IP
	})
	return snapshot
}

func (manager *Manager) WaitForRevision(ctx context.Context, revision uint64) {
	manager.mu.Lock()
	if manager.revision != revision {
		manager.mu.Unlock()
		return
	}
	changed := manager.changed
	manager.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-changed:
	}
}

func (manager *Manager) bumpRevisionLocked() {
	manager.revision++
	close(manager.changed)
	manager.changed = make(chan struct{})
}

func (manager *Manager) Process(ctx context.Context, detection engine.LegacyDetection, now time.Time) (Outcome, error) {
	if detection.GroupField != engine.GroupByIP || detection.SiteID == "" {
		return OutcomeSkipped, nil
	}
	address, err := netip.ParseAddr(detection.GroupValue)
	if err != nil {
		return OutcomeSkipped, nil
	}
	return manager.process(ctx, detection.RuleID, detection.LogSource, detection.SiteID, address, now)
}

func (manager *Manager) ProcessUniversal(ctx context.Context, detection engine.Detection, now time.Time) (Outcome, error) {
	if detection.ActionType != "challenge" {
		return OutcomeSkipped, nil
	}
	return manager.process(ctx, detection.RuleID, detection.SourceID, "", detection.GroupIP, now)
}

func (manager *Manager) process(ctx context.Context, ruleID, sourceID, expectedSite string, address netip.Addr, now time.Time) (Outcome, error) {
	if !address.IsValid() || address.Zone() != "" {
		return OutcomeSkipped, nil
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	site, ok := manager.sourceSite[sourceID]
	if !ok || manager.ruleSource[ruleID] != sourceID || (expectedSite != "" && expectedSite != site) {
		return OutcomeSkipped, nil
	}
	for key, lease := range manager.active {
		if !lease.ExpiresAt.After(now) {
			delete(manager.active, key)
		}
	}
	address = address.Unmap()
	key := storage.SoftBlockKey{SiteID: site, RuleID: ruleID, IP: address}
	if lease, ok := manager.active[key]; ok && lease.ExpiresAt.After(now) {
		return OutcomeAlreadyActive, nil
	}
	decision, err := manager.policy.EvaluateIP(ruleID, address, now, nil)
	if err != nil {
		return OutcomeFailed, err
	}
	if decision.Outcome != blockpolicy.OutcomeStartBlock {
		return OutcomeSkipped, nil
	}
	if len(manager.active) >= manager.capacity {
		if _, exists := manager.active[key]; !exists {
			return OutcomeFailed, fmt.Errorf("soft-block decision capacity %d reached", manager.capacity)
		}
	}
	lease := storage.SoftBlockLease{SiteID: site, RuleID: ruleID, SourceID: sourceID, IP: address, CreatedAt: now.UTC(), ExpiresAt: decision.ExpiresAt.UTC()}
	created, err := manager.store.PutSoftBlockLease(ctx, lease)
	if err != nil {
		return OutcomeFailed, err
	}
	if !created {
		return OutcomeAlreadyActive, nil
	}
	manager.active[key] = lease
	manager.bumpRevisionLocked()
	return OutcomeCreated, nil
}

// Restore reconciles persistent leases with the current mode, site/rule/source
// graph, expiry, and caller-provided whitelist policy before publishing them.
func (manager *Manager) Restore(ctx context.Context, cfg config.LegacyConfig, now time.Time, isWhitelisted func(netip.Addr, string) bool) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if err := manager.configureLocked(cfg); err != nil {
		return err
	}
	return manager.restoreLocked(ctx, now, isWhitelisted)
}

func (manager *Manager) restoreLocked(ctx context.Context, now time.Time, isWhitelisted func(netip.Addr, string) bool) error {
	leases, err := manager.store.SoftBlockDecisions(ctx)
	if err != nil {
		return err
	}
	if len(manager.ruleSource) == 0 {
		keys := make([]storage.SoftBlockKey, 0, len(leases))
		for _, lease := range leases {
			keys = append(keys, storage.SoftBlockKey{SiteID: lease.SiteID, RuleID: lease.RuleID, IP: lease.IP})
		}
		if _, err := manager.store.DeleteSoftBlockDecisions(ctx, keys, "revoked", "mode_disabled", now); err != nil {
			return fmt.Errorf("cancel soft-block decisions after mode change: %w", err)
		}
		manager.active = map[storage.SoftBlockKey]storage.SoftBlockLease{}
		manager.bumpRevisionLocked()
		return nil
	}
	manager.active = map[storage.SoftBlockKey]storage.SoftBlockLease{}
	for _, lease := range leases {
		key := storage.SoftBlockKey{SiteID: lease.SiteID, RuleID: lease.RuleID, IP: lease.IP.Unmap()}
		_, siteOK := manager.sourceSite[lease.SourceID]
		compatible := siteOK && manager.sourceSite[lease.SourceID] == lease.SiteID && manager.ruleSource[lease.RuleID] == lease.SourceID
		reason := ""
		if !lease.ExpiresAt.After(now) {
			reason = "expired"
		} else if !compatible {
			reason = "configuration_changed"
		} else if isWhitelisted != nil && isWhitelisted(key.IP, lease.RuleID) {
			reason = "whitelisted"
		}
		if reason != "" {
			eventType := "revoked"
			if reason == "expired" {
				eventType = "expired"
			}
			if _, err := manager.store.DeleteSoftBlockDecision(ctx, key, eventType, reason, now); err != nil {
				return fmt.Errorf("discard incompatible soft-block decision: %w", err)
			}
			continue
		}
		if len(manager.active) >= manager.capacity {
			return fmt.Errorf("stored soft-block decisions exceed capacity %d", manager.capacity)
		}
		manager.active[key] = lease
	}
	manager.bumpRevisionLocked()
	return nil
}

func (manager *Manager) Revoke(ctx context.Context, selector Selector, now time.Time) (int, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	keys := make([]storage.SoftBlockKey, 0)
	for key := range manager.active {
		if selector.SiteID != "" && selector.SiteID != key.SiteID {
			continue
		}
		if selector.RuleID != "" && selector.RuleID != key.RuleID {
			continue
		}
		if selector.IP.IsValid() && selector.IP.Unmap() != key.IP {
			continue
		}
		keys = append(keys, key)
	}
	if selector.IP.IsValid() && selector.IP.Zone() != "" {
		return 0, fmt.Errorf("IP selector must not have a zone")
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].SiteID != keys[j].SiteID {
			return keys[i].SiteID < keys[j].SiteID
		}
		if keys[i].RuleID != keys[j].RuleID {
			return keys[i].RuleID < keys[j].RuleID
		}
		return keys[i].IP.Compare(keys[j].IP) < 0
	})
	removed, err := manager.store.DeleteSoftBlockDecisions(ctx, keys, "revoked", "operator", now)
	if err != nil {
		return 0, fmt.Errorf("revoke soft-block decisions: %w", err)
	}
	for _, key := range keys {
		delete(manager.active, key)
	}
	if removed > 0 {
		manager.bumpRevisionLocked()
	}
	return removed, nil
}

func (manager *Manager) Cleanup(ctx context.Context, now time.Time) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	removed, err := manager.store.PruneSoftBlockDecisions(ctx, now)
	if err != nil {
		return err
	}
	for key, lease := range manager.active {
		if !lease.ExpiresAt.After(now) {
			delete(manager.active, key)
		}
	}
	if removed > 0 {
		manager.bumpRevisionLocked()
	}
	return nil
}

func (manager *Manager) Snapshot(now time.Time) ([]storage.SoftBlockLease, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	result := make([]storage.SoftBlockLease, 0, len(manager.active))
	for _, lease := range manager.active {
		if lease.ExpiresAt.After(now) {
			result = append(result, lease)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.SiteID != b.SiteID {
			return a.SiteID < b.SiteID
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.IP.Compare(b.IP) < 0
	})
	return result, nil
}

func (manager *Manager) Revision() uint64 {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.revision
}
