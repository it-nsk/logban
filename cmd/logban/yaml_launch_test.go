package main

import (
	"context"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/app"
	"github.com/it-nsk/logban/internal/config"
)

func TestMakeYAMLLaunchPlanSelectsFirewallBackendsAndCapabilities(t *testing.T) {
	cases := []struct {
		name       string
		backends   []string
		wantNFT    bool
		wantIPT    bool
		wantCaps   []string
		wantSocket bool
	}{
		{name: "void and challenge", backends: nil, wantCaps: []string{"net_admin", "net_raw"}},
		{name: "nftables", backends: []string{"nftables"}, wantNFT: true, wantCaps: []string{"net_raw"}, wantSocket: true},
		{name: "iptables", backends: []string{"iptables"}, wantIPT: true, wantSocket: true},
		{name: "hybrid", backends: []string{"iptables", "nftables"}, wantNFT: true, wantIPT: true, wantSocket: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cfg := yamlLaunchConfig(test.backends...)
			plan, err := makeYAMLLaunchPlan(cfg, "/custom/control.sock")
			if err != nil {
				t.Fatal(err)
			}
			if plan.UseNFTables != test.wantNFT || plan.UseIPTables != test.wantIPT {
				t.Fatalf("backend plan nft=%t iptables=%t", plan.UseNFTables, plan.UseIPTables)
			}
			if !reflect.DeepEqual(plan.DropCaps, test.wantCaps) {
				t.Fatalf("capabilities = %v, want %v", plan.DropCaps, test.wantCaps)
			}
			if got := plan.ControlSocket != ""; got != test.wantSocket {
				t.Fatalf("control socket enabled = %t, want %t", got, test.wantSocket)
			}
			if test.wantSocket && plan.ControlSocket != "/custom/control.sock" {
				t.Fatalf("control socket = %q", plan.ControlSocket)
			}
			if !reflect.DeepEqual(plan.BlockTCPPorts, []uint16{80, 443}) {
				t.Fatalf("ports = %v, want [80 443]", plan.BlockTCPPorts)
			}
		})
	}
}

func TestLaunchYAML09DoesNotInitializeBackendForVoidOrChallenge(t *testing.T) {
	cfg := yamlLaunchConfig()
	cfg.Actions = map[string]config.YAML09Action{
		"void-action":      {Type: "void", DedupeFor: 1},
		"challenge-action": {Type: "challenge"},
	}
	cfg.Rules = map[string]config.YAML09Rule{
		"void-rule":      {Action: "void-action"},
		"challenge-rule": {Action: "challenge-action"},
	}
	initialized := 0
	execCalls := 0
	var lifecycle []string
	hooks := yamlLaunchHooks{
		initNFTables: func(context.Context, []uint16) error { initialized++; return nil },
		initIPTables: func(context.Context, []uint16) error { initialized++; return nil },
		lookPath:     func(string) (string, error) { return "/usr/bin/setpriv", nil },
		executable:   func() (string, error) { return "/usr/bin/logban", nil },
		exec: func(_ string, args, _ []string) error {
			lifecycle = append(lifecycle, "exec")
			execCalls++
			joined := strings.Join(args, " ")
			if !strings.Contains(joined, "--inh-caps=-net_admin,-net_raw") || strings.Contains(joined, "--control-socket") || strings.Contains(joined, "--web-socket") {
				t.Fatalf("no-firewall child arguments = %v", args)
			}
			return nil
		},
		reconcileDisabled: func(_ context.Context, legacy config.Config, firewall action.Action, _ *slog.Logger) error {
			lifecycle = append(lifecycle, "cleanup")
			if legacy.DatabasePath != cfg.System.Database || legacy.BlockMode != config.BlockModeDryRun || legacy.BlockDuration != cfg.System.BlockDuration {
				t.Fatalf("cleanup config = %+v", legacy)
			}
			router, ok := firewall.(action.Router)
			if !ok || len(router.All) != 2 {
				t.Fatalf("cleanup action = %#v, want router with both firewall backends", firewall)
			}
			if _, ok := router.All[0].(*action.NFTables); !ok {
				t.Fatalf("cleanup backend 0 = %T, want NFTables", router.All[0])
			}
			if _, ok := router.All[1].(*action.IPTables); !ok {
				t.Fatalf("cleanup backend 1 = %T, want IPTables", router.All[1])
			}
			return nil
		},
		run: func(context.Context, app.RunOptions, *slog.Logger) error {
			t.Fatal("run hook should not be used")
			return nil
		},
	}
	if err := launchYAML09(context.Background(), nil, runOptions{Config: "config.yaml"}, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), hooks); err != nil {
		t.Fatal(err)
	}
	if initialized != 0 || execCalls != 1 {
		t.Fatalf("backend initializations=%d exec calls=%d, want 0 and 1", initialized, execCalls)
	}
	if !reflect.DeepEqual(lifecycle, []string{"cleanup", "exec"}) {
		t.Fatalf("lifecycle order = %v, want cleanup before exec", lifecycle)
	}
}

func TestLaunchYAML09PassesWebSocketForReadOnlyPreview(t *testing.T) {
	cfg := yamlLaunchConfig("nftables", "iptables")
	webPath := "/tmp/config-preview.sock"
	var got app.RunOptions
	hooks := yamlLaunchHooks{
		initNFTables:      func(context.Context, []uint16) error { return nil },
		initIPTables:      func(context.Context, []uint16) error { return nil },
		reconcileDisabled: func(context.Context, config.Config, action.Action, *slog.Logger) error { return nil },
		run:               func(_ context.Context, options app.RunOptions, _ *slog.Logger) error { got = options; return nil },
	}
	if err := launchYAML09(context.Background(), nil, runOptions{Config: "config.yaml", WebSocket: webPath}, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), hooks); err != nil {
		t.Fatal(err)
	}
	if got.WebSocketPath != webPath {
		t.Fatalf("run WebSocketPath = %q, want %q", got.WebSocketPath, webPath)
	}
}

func TestLaunchYAML09NftablesPreflightAndSetprivPlan(t *testing.T) {
	cfg := yamlLaunchConfig("nftables")
	var initPorts []uint16
	var execPath string
	var execArgs []string
	runCalls := 0
	hooks := yamlLaunchHooks{
		initNFTables: func(_ context.Context, ports []uint16) error { initPorts = append([]uint16(nil), ports...); return nil },
		initIPTables: func(context.Context, []uint16) error { t.Fatal("iptables initialization not expected"); return nil },
		lookPath:     func(name string) (string, error) { return "/usr/bin/" + name, nil },
		executable:   func() (string, error) { return "/usr/bin/logban", nil },
		exec: func(path string, args, _ []string) error {
			execPath, execArgs = path, append([]string(nil), args...)
			return nil
		},
		run: func(context.Context, app.RunOptions, *slog.Logger) error { runCalls++; return nil },
	}
	args := []string{"--config", "config.yaml", "--once"}
	if err := launchYAML09(context.Background(), args, runOptions{Config: "config.yaml", Once: true}, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), hooks); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(initPorts, []uint16{80, 443}) {
		t.Fatalf("initialized nftables ports = %v", initPorts)
	}
	if execPath != "/usr/bin/setpriv" || runCalls != 0 {
		t.Fatalf("exec path=%q run calls=%d", execPath, runCalls)
	}
	wantPrefix := []string{"/usr/bin/setpriv", "--no-new-privs", "--inh-caps=-net_raw", "--ambient-caps=-net_raw", "--", "/usr/bin/logban", "run"}
	if !reflect.DeepEqual(execArgs[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("setpriv args prefix = %v, want %v", execArgs, wantPrefix)
	}
	if !hasFlag(execArgs, "--control-socket") || hasFlag(execArgs, "--web-socket") {
		t.Fatalf("YAML child sockets = %v; want control only", execArgs)
	}
}

func TestLaunchYAML09IPTablesAndHybridPreflight(t *testing.T) {
	for _, backends := range [][]string{{"iptables"}, {"iptables", "nftables"}} {
		cfg := yamlLaunchConfig(backends...)
		var initialized []string
		var gotPorts [][]uint16
		runCalls := 0
		hooks := yamlLaunchHooks{
			initNFTables: func(_ context.Context, ports []uint16) error {
				initialized = append(initialized, "nftables")
				gotPorts = append(gotPorts, append([]uint16(nil), ports...))
				return nil
			},
			initIPTables: func(_ context.Context, ports []uint16) error {
				initialized = append(initialized, "iptables")
				gotPorts = append(gotPorts, append([]uint16(nil), ports...))
				return nil
			},
			lookPath:   func(string) (string, error) { t.Fatal("setpriv not needed for iptables or hybrid"); return "", nil },
			executable: func() (string, error) { t.Fatal("executable not needed"); return "", nil },
			exec:       func(string, []string, []string) error { t.Fatal("exec not expected"); return nil },
			lookupGroup: func(name string) (string, error) {
				if name != "test-feed" {
					t.Fatalf("group lookup name=%q", name)
				}
				return "5432", nil
			},
			run: func(_ context.Context, options app.RunOptions, _ *slog.Logger) error {
				runCalls++
				if options.ControlSocketPath == "" {
					t.Fatal("firewall run lacks control socket")
				}
				if options.SoftFeedSocketPath != "/tmp/yaml-feed.sock" || options.SoftFeedSocketGroupID == nil || *options.SoftFeedSocketGroupID != 5432 {
					t.Fatalf("soft-feed options path=%q groupID=%v", options.SoftFeedSocketPath, options.SoftFeedSocketGroupID)
				}
				return nil
			},
		}
		if err := launchYAML09(context.Background(), nil, runOptions{Config: "config.yaml", SoftFeedSocket: "/tmp/yaml-feed.sock", SoftFeedGroup: "test-feed"}, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), hooks); err != nil {
			t.Fatal(err)
		}
		wantInitialized := backends
		if len(wantInitialized) == 2 {
			wantInitialized = []string{"nftables", "iptables"}
		}
		if !reflect.DeepEqual(initialized, wantInitialized) || runCalls != 1 {
			t.Fatalf("initialized=%v run calls=%d, want %v and 1", initialized, runCalls, wantInitialized)
		}
		for _, ports := range gotPorts {
			if !reflect.DeepEqual(ports, []uint16{80, 443}) {
				t.Fatalf("backend ports=%v", ports)
			}
		}
	}
}

func yamlLaunchConfig(backends ...string) config.YAML09Config {
	cfg := config.YAML09Config{
		System: config.YAML09System{Database: "/tmp/yaml-launch.sqlite", BlockDuration: 5 * time.Minute, BlockTCPPorts: []uint16{80, 443}},
		Actions: map[string]config.YAML09Action{
			"void-action":      {Type: "void", DedupeFor: 1},
			"challenge-action": {Type: "challenge"},
		},
		Rules: map[string]config.YAML09Rule{
			"void-rule":      {Action: "void-action"},
			"challenge-rule": {Action: "challenge-action"},
		},
	}
	for _, backend := range backends {
		actionID := backend + "-action"
		ruleID := backend + "-rule"
		cfg.Actions[actionID] = config.YAML09Action{Type: "firewall", Backend: backend}
		cfg.Rules[ruleID] = config.YAML09Rule{Action: actionID}
	}
	return cfg
}
