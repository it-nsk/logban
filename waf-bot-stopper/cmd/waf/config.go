// This file loads startup settings from JSON and applies CLI overrides.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const maxNFTQueueSize = 1_000_000

type startupConfig struct {
	Socket       string `json:"socket"`
	Allowlist    string `json:"allowlist"`
	BotLimits    bool   `json:"bot_limits"`
	NFTTable     string `json:"nft_table"`
	NFTSet       string `json:"nft_set"`
	NFTQueueSize int    `json:"nft_queue_size"`
}

func readStartupConfig(flags *flag.FlagSet, args []string) (startupConfig, error) {
	var cli startupConfig
	path := flags.String("config", "", "Path to a JSON configuration file")
	flags.StringVar(&cli.Socket, "socket", "", "Unix socket path in a directory restricted to the WAF and Nginx")
	flags.StringVar(&cli.Allowlist, "allowlist", "", "IPv4 allowlist file")
	flags.BoolVar(&cli.BotLimits, "bot-limits", false, "Enable User-Agent bot quotas")
	flags.StringVar(&cli.NFTSet, "nft-set", "", "Existing IPv4 timeout set in the configured inet table")
	if err := flags.Parse(args); err != nil {
		return startupConfig{}, err
	}

	cfg := &startupConfig{NFTTable: "waf", NFTQueueSize: maxNFTQueueSize}
	if *path != "" {
		file, err := os.Open(*path)
		if err != nil {
			return startupConfig{}, err
		}
		defer file.Close()
		decoder := json.NewDecoder(file)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&cfg); err != nil {
			return startupConfig{}, fmt.Errorf("config %s: %w", *path, err)
		}
		if cfg == nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			return startupConfig{}, fmt.Errorf("config %s: expected exactly one JSON object", *path)
		}
	}
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "socket":
			cfg.Socket = cli.Socket
		case "allowlist":
			cfg.Allowlist = cli.Allowlist
		case "bot-limits":
			cfg.BotLimits = cli.BotLimits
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
	return *cfg, nil
}
