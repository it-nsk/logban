package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

// DecodeLegacy validates a JSON document without reading or writing a configuration file.
func DecodeLegacy(r io.Reader) (LegacyConfig, error) { return decode(r, "document", "") }

// WhitelistRevision identifies the effective global and rule-level allow lists.
func WhitelistRevision(cfg LegacyConfig) string {
	lists := map[string][]string{"": cfg.Engine.IgnoreIPs}
	for _, rule := range cfg.Engine.Rules {
		lists[rule.ID] = rule.IgnoreIPs
	}
	b, _ := json.Marshal(lists)
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:])
}
