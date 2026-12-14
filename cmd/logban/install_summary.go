package main

import (
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/it-nsk/logban/internal/config"
)

func installSummaryCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("install-summary", flag.ContinueOnError)
	flags.SetOutput(out)
	configPath := flags.String("config", config.DefaultPath, "configuration file")
	logFile := flags.String("log-file", "", "effective log_file override from the installer")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected install-summary arguments: %v", flags.Args())
	}
	cfg, err := config.LoadWithLogFile(*configPath, *logFile)
	if err != nil {
		return err
	}

	var enabled, disabled int
	ruleOverrides := false
	for _, rule := range cfg.Engine.Rules {
		if rule.ExplicitlyDisabled {
			disabled++
			continue
		}
		enabled++
		if config.EffectiveRuleAction(cfg.BlockMode, rule) != cfg.BlockMode {
			ruleOverrides = true
		}
	}
	mode := cfg.BlockMode
	if mode == config.BlockModeHybrid || ruleOverrides {
		mode += " (see per-rule actions below)"
	}
	fmt.Fprintf(out, "  Protection mode: %s\n", mode)
	fmt.Fprintf(out, "  Database:        %s\n", terminalText(cfg.DatabasePath))
	fmt.Fprintf(out, "\n  Log sources (%d)\n", len(cfg.LogSources))
	if len(cfg.LogSources) == 0 {
		fmt.Fprintln(out, "    WARNING: No log sources. Monitoring is paused. Add a source and enable a rule.")
	}
	for _, source := range cfg.LogSources {
		fmt.Fprintf(out, "    %s (%s)\n", terminalText(source.ID), source.Format)
		for _, path := range source.Paths {
			fmt.Fprintf(out, "      %s\n", terminalText(path))
		}
	}
	fmt.Fprintf(out, "\n  Enabled rules (%d)", enabled)
	if disabled > 0 {
		fmt.Fprintf(out, " · %d disabled", disabled)
	}
	fmt.Fprintln(out)
	for _, rule := range cfg.Engine.Rules {
		if !rule.ExplicitlyDisabled {
			fmt.Fprintf(out, "    %s  [%s → %s]\n", terminalText(rule.ID),
				terminalText(rule.LogSource), config.EffectiveRuleAction(cfg.BlockMode, rule))
		}
	}
	return nil
}

// Keep paths and IDs readable while escaping controls from configuration files.
func terminalText(value string) string {
	quoted := strconv.QuoteToGraphic(value)
	return quoted[1 : len(quoted)-1]
}
