package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/blockmanager"
	"github.com/it-nsk/logban/internal/blockpolicy"
	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/history"
	"github.com/it-nsk/logban/internal/storage"
)

var rewriteApplyRouterFactory = buildRewriteApplyRouter

func buildRewriteApplyRouter(cfg config.YAML09Config) (action.Action, error) {
	byBackend := map[string]action.Action{}
	byRule := map[string]action.Action{}
	backendByRule := map[string]string{}
	all := []action.Action{}
	for ruleID, rule := range cfg.Rules {
		a := cfg.Actions[rule.Action]
		if a.Type != "firewall" {
			continue
		}
		backend := byBackend[a.Backend]
		if backend == nil {
			switch a.Backend {
			case "nftables":
				backend = &action.NFTables{BlockTCPPorts: append([]uint16(nil), cfg.System.BlockTCPPorts...)}
			case "iptables":
				backend = &action.IPTables{BlockTCPPorts: append([]uint16(nil), cfg.System.BlockTCPPorts...)}
			default:
				return nil, fmt.Errorf("unsupported firewall backend %q", a.Backend)
			}
			byBackend[a.Backend] = backend
			all = append(all, backend)
		}
		byRule[ruleID] = backend
		backendByRule[ruleID] = a.Backend
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("rewrite plan has no configured firewall backend")
	}
	return action.Router{ByRule: byRule, All: all, ByBackend: byBackend, BackendByRule: backendByRule}, nil
}

func historyRewriteApplyCommand(ctx context.Context, args []string, out io.Writer) error {
	var cfgPath, planPath, confirm string
	var sourceFiles historySourceFileFlags
	var tempDir string
	flags := flag.NewFlagSet("history rewrite-apply", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.StringVar(&cfgPath, "config", configPath(), "YAML 0.9 configuration")
	flags.Var(&sourceFiles, "source-file", "explicit input file SOURCE=ABS_PATH")
	flags.StringVar(&planPath, "plan", "", "saved rewrite plan artifact")
	flags.StringVar(&confirm, "confirm-plan", "", "exact plan ID confirmation")
	flags.StringVar(&tempDir, "temp-directory", "", "existing temp directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if planPath == "" || confirm == "" || !filepath.IsAbs(planPath) {
		return fmt.Errorf("--plan absolute path and --confirm-plan are required")
	}
	_, yc, err := loadHistoryImportConfig(cfgPath)
	if err != nil {
		return err
	}
	if yc == nil {
		return fmt.Errorf("history rewrite-apply requires YAML 0.9 configuration")
	}
	if !yc.System.RewriteHistory {
		return fmt.Errorf("system.rewrite_history is false; refusing historical rewrite apply")
	}
	manifest := make(map[string][]string, len(sourceFiles))
	for _, v := range sourceFiles {
		id, path, ok := strings.Cut(v, "=")
		if !ok || id == "" || path == "" || !filepath.IsAbs(path) {
			return fmt.Errorf("--source-file must be SOURCE=ABS_PATH")
		}
		manifest[id] = append(manifest[id], path)
	}
	if len(manifest) != len(yc.Sources) {
		return fmt.Errorf("--source-file must cover every configured file source")
	}
	for id := range yc.Sources {
		if len(manifest[id]) == 0 {
			return fmt.Errorf("--source-file is required for source %q", id)
		}
	}
	initialLockPath, err := storage.DatabaseRuntimeLockPath(yc.System.Database)
	if err != nil {
		return err
	}
	lock, err := storage.AcquireDatabaseRuntimeLock(yc.System.Database)
	if err != nil {
		return err
	}
	defer lock.Close()
	_, lockedConfig, err := loadHistoryImportConfig(cfgPath)
	if err != nil {
		return err
	}
	if lockedConfig == nil {
		return fmt.Errorf("history rewrite-apply requires YAML 0.9 configuration")
	}
	lockedPath, err := storage.DatabaseRuntimeLockPath(lockedConfig.System.Database)
	if err != nil {
		return err
	}
	if lockedPath != initialLockPath {
		return fmt.Errorf("configuration database changed while acquiring runtime lock; retry apply")
	}
	if !lockedConfig.System.RewriteHistory {
		return fmt.Errorf("system.rewrite_history is false; refusing historical rewrite apply")
	}
	yc = lockedConfig
	stored, err := history.ReadUniversalRewritePlanArtifact(planPath)
	if err != nil {
		return err
	}
	if stored.PlanID != confirm {
		return fmt.Errorf("confirmation plan ID does not match artifact")
	}
	fresh, err := buildUniversalRewriteArtifact(ctx, *yc, manifest, tempDir, time.Now().UTC())
	if err != nil {
		return err
	}
	if fresh.PlanID != stored.PlanID {
		return fmt.Errorf("rewrite plan is stale: current plan ID is %s", fresh.PlanID)
	}
	router, err := rewriteApplyRouterFactory(*yc)
	if err != nil {
		return err
	}
	policy, err := blockpolicy.New(yc.System.BlockDuration)
	if err != nil {
		return err
	}
	store, err := storage.Open(yc.System.Database)
	if err != nil {
		return err
	}
	defer store.Close()
	manager, err := blockmanager.New(policy, yc.System.BlockDuration, router, store)
	if err != nil {
		return err
	}
	asOf := fresh.Plan.AsOf
	current, err := store.UnexpiredBlocks(ctx, asOf)
	if err != nil {
		return err
	}
	rewrite := storage.FirewallLeaseRewrite{AsOf: asOf, ExpectedCurrent: current}
	for _, change := range fresh.Plan.LeaseChanges {
		switch change.Kind {
		case "add":
			rewrite.Add = append(rewrite.Add, applyLeaseTarget(*change.New, *yc))
		case "replace":
			rewrite.Replace = append(rewrite.Replace, storage.FirewallLeaseReplacement{Old: applyLeaseTarget(*change.Old, *yc), New: applyLeaseTarget(*change.New, *yc)})
		case "release":
			rewrite.Release = append(rewrite.Release, applyLeaseTarget(*change.Old, *yc))
		default:
			return fmt.Errorf("unsupported planned lease change %q", change.Kind)
		}
	}
	if err := manager.ApplyFirewallLeaseRewrite(ctx, rewrite); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Rewrite applied: %s\n", fresh.PlanID)
	return err
}

func applyLeaseTarget(l history.HistoricalFirewallLease, cfg config.YAML09Config) storage.FirewallLeaseTarget {
	actionID := l.ActionID
	if actionID == "" {
		if rule, ok := cfg.Rules[l.RuleID]; ok {
			actionID = rule.Action
		}
	}
	return storage.FirewallLeaseTarget{IP: netip.Addr(l.IP), RuleID: l.RuleID, ActionID: actionID, Backend: l.Backend, StartedAt: l.StartedAt, ExpiresAt: l.ExpiresAt}
}
