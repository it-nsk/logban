// This file sends new WAF bans to an optional nftables timeout set.
package main

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"time"
)

var nftName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func startNFTables(ctx context.Context, table, set string, queueSize int) (func(netip.Addr, time.Duration), error) {
	if !nftName.MatchString(table) {
		return nil, fmt.Errorf("invalid nftables table name %q", table)
	}
	if !nftName.MatchString(set) {
		return nil, fmt.Errorf("invalid nftables set name %q", set)
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil, err
	}
	type ban struct {
		ip    netip.Addr
		until time.Time
	}
	queue := make(chan ban, queueSize)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ban := <-queue:
				left := time.Until(ban.until)
				if left <= 0 {
					continue
				}
				seconds := strconv.FormatInt(int64((left+time.Second-1)/time.Second), 10)
				commandCtx, cancel := context.WithTimeout(ctx, time.Second)
				out, err := exec.CommandContext(commandCtx, nft, "add", "element", "inet", table, set,
					"{", ban.ip.String(), "timeout", seconds+"s", "}").CombinedOutput()
				cancel()
				if err != nil {
					log.Printf("nftables ban for %s: %v: %s", ban.ip, err, out)
				}
			}
		}
	}()
	return func(ip netip.Addr, duration time.Duration) {
		select {
		case queue <- ban{ip, time.Now().Add(duration)}:
		default:
			log.Printf("nftables queue full for %s", ip)
		}
	}, nil
}
