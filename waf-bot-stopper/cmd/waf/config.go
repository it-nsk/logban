// This file loads startup settings from JSON and applies CLI overrides.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"waf-script/internal/waf"
)

const maxNFTQueueSize = 1_000_000

type startupConfig struct {
	Socket       string `json:"socket"`
	Allowlist    string `json:"allowlist"`
	NFTTable     string `json:"nft_table"`
	NFTSet       string `json:"nft_set"`
	NFTQueueSize int    `json:"nft_queue_size"`
	Sys          struct {
		MaxIPs int `json:"sys_max_ips"`
	} `json:"sys"`
	DDoS struct {
		ObservationTime int    `json:"ddos_observation_time"`
		BanDuration     int    `json:"ddos_ban_duration"`
		Threshold       int    `json:"ddos_threshold"`
		Window          int    `json:"ddos_window"`
		Path            string `json:"ddos_path"`
	} `json:"ddos"`
	Bot waf.BotConfig `json:"bot"`
}

func readStartupConfig(flags *flag.FlagSet, args []string) (startupConfig, error) {
	var cli startupConfig
	path := flags.String("config", "", "Path to a JSON configuration file")
	flags.StringVar(&cli.Socket, "socket", "", "Unix socket path in a directory restricted to the WAF and Nginx")
	flags.StringVar(&cli.Allowlist, "allowlist", "", "IPv4 allowlist file")
	flags.BoolVar(&cli.Bot.Enabled, "bot-limits", false, "Enable User-Agent bot quotas")
	flags.StringVar(&cli.NFTSet, "nft-set", "", "Existing IPv4 timeout set in the configured inet table")
	if err := flags.Parse(args); err != nil {
		return startupConfig{}, err
	}

	cfg := &startupConfig{Bot: waf.DefaultBotConfig(), NFTTable: "waf", NFTQueueSize: maxNFTQueueSize}
	cfg.Sys.MaxIPs = 100_000
	cfg.DDoS.ObservationTime = 1
	cfg.DDoS.BanDuration = 3600
	cfg.DDoS.Threshold = 21
	cfg.DDoS.Window = 10
	cfg.DDoS.Path = "^/$"
	if *path != "" {
		file, err := os.Open(*path)
		if err != nil {
			return startupConfig{}, err
		}
		defer file.Close()
		decoder := json.NewDecoder(file)
		decoder.DisallowUnknownFields()
		input := &struct {
			*startupConfig
			LegacyBotLimits *bool `json:"bot_limits"`
		}{startupConfig: cfg}
		if err := decoder.Decode(&input); err != nil {
			return startupConfig{}, fmt.Errorf("config %s: %w", *path, err)
		}
		if input == nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			return startupConfig{}, fmt.Errorf("config %s: expected exactly one JSON object", *path)
		}
		if input.LegacyBotLimits != nil {
			cfg.Bot.Enabled = *input.LegacyBotLimits
		}
	}
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "socket":
			cfg.Socket = cli.Socket
		case "allowlist":
			cfg.Allowlist = cli.Allowlist
		case "bot-limits":
			cfg.Bot.Enabled = cli.Bot.Enabled
		case "nft-set":
			cfg.NFTSet = cli.NFTSet
		}
	})
	if cfg.Socket == "" || flags.NArg() != 0 {
		return startupConfig{}, errors.New("usage: waf [-config PATH] [-socket PATH] (socket path required)")
	}
	if cfg.NFTQueueSize < 1 || cfg.NFTQueueSize > maxNFTQueueSize {
		return startupConfig{}, fmt.Errorf("nft_queue_size must be between 1 and %d", maxNFTQueueSize)
	}
	if cfg.NFTSet != "" {
		if !nftName.MatchString(cfg.NFTTable) {
			return startupConfig{}, fmt.Errorf("invalid nftables table name %q", cfg.NFTTable)
		}
		if !nftName.MatchString(cfg.NFTSet) {
			return startupConfig{}, fmt.Errorf("invalid nftables set name %q", cfg.NFTSet)
		}
	}
	return *cfg, nil
}

func (cfg startupConfig) ipPolicy() (waf.IPPolicy, error) {
	if cfg.Sys.MaxIPs < 1 {
		return waf.IPPolicy{}, errors.New("sys_max_ips must be positive")
	}
	if cfg.DDoS.Threshold < 2 || cfg.DDoS.Threshold > 10_000 {
		return waf.IPPolicy{}, errors.New("ddos_threshold must be between 2 and 10000")
	}
	for name, seconds := range map[string]int{
		"observation_time": cfg.DDoS.ObservationTime,
		"ban_duration":     cfg.DDoS.BanDuration,
		"window":           cfg.DDoS.Window,
	} {
		if seconds <= 0 || uint64(seconds) > uint64((1<<63-1)/time.Second) {
			return waf.IPPolicy{}, fmt.Errorf("ddos_%s must be a positive duration in seconds", name)
		}
	}
	if cfg.DDoS.Path == "" {
		return waf.IPPolicy{}, errors.New("ddos_path must not be empty")
	}
	path, err := regexp.Compile(cfg.DDoS.Path)
	if err != nil {
		return waf.IPPolicy{}, fmt.Errorf("ddos_path: %w", err)
	}
	return waf.IPPolicy{
		MaxIPs:      cfg.Sys.MaxIPs,
		Observation: time.Duration(cfg.DDoS.ObservationTime) * time.Second,
		BanDuration: time.Duration(cfg.DDoS.BanDuration) * time.Second,
		Threshold:   cfg.DDoS.Threshold,
		Window:      time.Duration(cfg.DDoS.Window) * time.Second,
		Path:        path,
	}, nil
}
