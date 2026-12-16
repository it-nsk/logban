package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/app"
	"github.com/it-nsk/logban/internal/config"
	"github.com/it-nsk/logban/internal/control"
)

type yamlLaunchPlan struct {
	UseNFTables   bool
	UseIPTables   bool
	BlockTCPPorts []uint16
	ControlSocket string
	DropCaps      []string
}

func syscallExec(path string, args []string, env []string) error {
	return syscall.Exec(path, args, env)
}

func isYAML09Document(data []byte) bool {
	trimmed := strings.TrimSpace(string(data))
	return trimmed != "" && !strings.HasPrefix(trimmed, "{")
}

func makeYAMLLaunchPlan(cfg config.YAML09Config, controlSocket string) (yamlLaunchPlan, error) {
	plan := yamlLaunchPlan{BlockTCPPorts: append([]uint16(nil), cfg.System.BlockTCPPorts...)}
	for _, rule := range cfg.Rules {
		actionDefinition := cfg.Actions[rule.Action]
		if actionDefinition.Type != "firewall" {
			continue
		}
		switch actionDefinition.Backend {
		case "nftables":
			plan.UseNFTables = true
		case "iptables":
			plan.UseIPTables = true
		default:
			return yamlLaunchPlan{}, fmt.Errorf("rule action %q has unsupported firewall backend %q", rule.Action, actionDefinition.Backend)
		}
	}
	if plan.UseNFTables || plan.UseIPTables {
		plan.ControlSocket = controlSocket
		if plan.ControlSocket == "" {
			plan.ControlSocket = control.DefaultSocketPath
		}
	}
	switch {
	case plan.UseNFTables && !plan.UseIPTables:
		plan.DropCaps = []string{"net_raw"}
	case !plan.UseNFTables && !plan.UseIPTables:
		plan.DropCaps = []string{"net_admin", "net_raw"}
	}
	return plan, nil
}

type yamlLaunchHooks struct {
	initNFTables      func(context.Context, []uint16) error
	initIPTables      func(context.Context, []uint16) error
	lookPath          func(string) (string, error)
	executable        func() (string, error)
	exec              func(string, []string, []string) error
	run               func(context.Context, app.RunOptions, *slog.Logger) error
	lookupGroup       func(string) (string, error)
	reconcileDisabled func(context.Context, config.Config, action.Action, *slog.Logger) error
}

func defaultYAMLLaunchHooks() yamlLaunchHooks {
	return yamlLaunchHooks{
		initNFTables: func(ctx context.Context, ports []uint16) error {
			return (&action.NFTables{BlockTCPPorts: append([]uint16(nil), ports...)}).Initialize(ctx)
		},
		initIPTables: func(ctx context.Context, ports []uint16) error {
			return (&action.IPTables{BlockTCPPorts: append([]uint16(nil), ports...)}).Initialize(ctx)
		},
		lookPath:   exec.LookPath,
		executable: os.Executable,
		exec:       syscallExec,
		run:        app.Run,
		lookupGroup: func(name string) (string, error) {
			group, err := user.LookupGroup(name)
			if err != nil {
				return "", err
			}
			return group.Gid, nil
		},
		reconcileDisabled: app.ReconcileDisabledFirewalls,
	}
}

func launchYAML09(ctx context.Context, args []string, options runOptions, cfg config.YAML09Config, logger *slog.Logger, hooks yamlLaunchHooks) error {
	if options.LogFile != "" {
		return fmt.Errorf("--log-file cannot be used with YAML 0.9; configure sources.<id>.path or paths")
	}
	if options.WebSocket != "" {
		return fmt.Errorf("YAML 0.9 launch does not support the web/config editor socket yet")
	}
	plan, err := makeYAMLLaunchPlan(cfg, options.ControlSocket)
	if err != nil {
		return err
	}
	if plan.ControlSocket == "" && options.ControlSocket != "" {
		return fmt.Errorf("--control-socket requires a configured YAML 0.9 firewall action")
	}
	var softFeedGroupID *int
	if options.SoftFeedGroup != "" {
		gid, err := hooks.lookupGroup(options.SoftFeedGroup)
		if err != nil {
			return fmt.Errorf("lookup soft feed socket group %q: %w", options.SoftFeedGroup, err)
		}
		parsed, err := strconv.Atoi(gid)
		if err != nil {
			return fmt.Errorf("parse soft feed socket group GID: %w", err)
		}
		softFeedGroupID = &parsed
	}
	ports := append([]uint16(nil), plan.BlockTCPPorts...)
	if plan.UseNFTables {
		if err := hooks.initNFTables(ctx, ports); err != nil {
			return fmt.Errorf("initialize nftables blocking: %w", err)
		}
	}
	if plan.UseIPTables {
		if err := hooks.initIPTables(ctx, ports); err != nil {
			return fmt.Errorf("initialize iptables/ipset blocking: %w", err)
		}
	}
	if !plan.UseNFTables && !plan.UseIPTables {
		cleanupConfig := config.Config{
			DatabasePath:  cfg.System.Database,
			BlockMode:     config.BlockModeDryRun,
			BlockDuration: cfg.System.BlockDuration,
		}
		cleanupAction := action.Router{All: []action.Action{
			&action.NFTables{BlockTCPPorts: append([]uint16(nil), ports...)},
			&action.IPTables{BlockTCPPorts: append([]uint16(nil), ports...)},
		}}
		if err := hooks.reconcileDisabled(ctx, cleanupConfig, cleanupAction, logger); err != nil {
			return fmt.Errorf("reconcile disabled YAML 0.9 firewalls: %w", err)
		}
	}
	logger.Warn("YAML 0.9 launch currently starts without the web/config editor socket")
	if len(plan.DropCaps) == 0 {
		return hooks.run(ctx, yamlRunOptions(options, plan, softFeedGroupID), logger)
	}
	setpriv, err := hooks.lookPath("setpriv")
	if err != nil {
		return fmt.Errorf("YAML 0.9 launch requires util-linux setpriv to drop capabilities: %w", err)
	}
	binary, err := hooks.executable()
	if err != nil {
		return fmt.Errorf("locate logban executable: %w", err)
	}
	childArgs := setprivDropArgs(setpriv, plan.DropCaps)
	childArgs = append(childArgs, "--", binary, "run")
	childArgs = append(childArgs, args...)
	if plan.ControlSocket != "" && !hasFlag(args, "--control-socket") {
		childArgs = append(childArgs, "--control-socket", plan.ControlSocket)
	}
	return hooks.exec(setpriv, childArgs, os.Environ())
}

func yamlRunOptions(options runOptions, plan yamlLaunchPlan, softFeedGroupID *int) app.RunOptions {
	return app.RunOptions{
		Config: options.Config, FromStart: options.FromStart, Once: options.Once,
		PrintLines: options.PrintLines, PrintEvents: options.PrintEvents,
		ControlSocketPath:  plan.ControlSocket,
		SoftFeedSocketPath: options.SoftFeedSocket, SoftFeedSocketGroupID: softFeedGroupID,
	}
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == name || strings.HasPrefix(arg, name+"=") {
			return true
		}
	}
	return false
}
