package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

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
	data, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	if *logFile != "" {
		return fmt.Errorf("--log-file is not supported; configure sources.<id>.path")
	}
	cfg, err := config.Decode(strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	return printInstallSummary(out, cfg)
}

func printInstallSummary(out io.Writer, cfg config.Config) error {
	sourceIDs := make([]string, 0, len(cfg.Sources))
	for id := range cfg.Sources {
		sourceIDs = append(sourceIDs, id)
	}
	sort.Strings(sourceIDs)
	fmt.Fprintf(out, "  Protection mode: rule actions\n")
	fmt.Fprintf(out, "  Database:        %s\n", terminalText(cfg.System.Database))
	fmt.Fprintf(out, "\n  Log sources (%d)\n", len(sourceIDs))
	for _, id := range sourceIDs {
		source := cfg.Sources[id]
		fmt.Fprintf(out, "    %s (%s)\n", terminalText(id), terminalText(source.Type))
		if source.Path != "" {
			fmt.Fprintf(out, "      %s\n", terminalText(source.Path))
		}
	}
	siteIDs := []string{}
	if cfg.SoftBlock != nil {
		for id := range cfg.SoftBlock.Sites {
			siteIDs = append(siteIDs, id)
		}
	}
	sort.Strings(siteIDs)
	fmt.Fprintf(out, "\n  CAPTCHA sites (%d)\n", len(siteIDs))
	for _, id := range siteIDs {
		site := cfg.SoftBlock.Sites[id]
		fmt.Fprintf(out, "    %s  [hosts: %s; sources: %s]\n", terminalText(id), terminalText(strings.Join(site.Hosts, ", ")), terminalText(strings.Join(site.LogSources, ", ")))
	}
	ruleIDs := make([]string, 0, len(cfg.Rules))
	for id := range cfg.Rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	fmt.Fprintf(out, "\n  Rules (%d)\n", len(ruleIDs))
	for _, id := range ruleIDs {
		rule := cfg.Rules[id]
		action := cfg.Actions[rule.Action]
		fmt.Fprintf(out, "    %s  [%s → %s]\n", terminalText(id), terminalText(rule.Event), terminalText(action.Type))
	}
	return nil
}

// Keep paths and IDs readable while escaping controls from configuration files.
func terminalText(value string) string {
	quoted := strconv.QuoteToGraphic(value)
	return quoted[1 : len(quoted)-1]
}
