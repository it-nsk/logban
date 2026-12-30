// Command waf owns the process lifecycle and serves HTTP on a Unix socket.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"waf-script/internal/waf"
)

// requestHeaderTimeout limits how long the server waits to receive request headers.
const requestHeaderTimeout = 5 * time.Second

// shutdownTimeout gives active requests time to finish after a shutdown signal.
const shutdownTimeout = 10 * time.Second

// main parses startup flags, binds the socket, and shuts down HTTP on SIGINT or SIGTERM.
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--info" {
		if err := runInfo(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "stat" {
		if err := runStat(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	args := os.Args[1:]
	checking := len(args) > 0 && args[0] == "-t"
	if checking {
		if len(args) != 2 || args[1] == "" {
			log.Fatal("usage: waf -t PATH")
		}
		args = []string{"-config", args[1]}
	}
	cfg, err := readStartupConfig(flag.CommandLine, args)
	if err != nil {
		log.Fatal(err)
	}

	policy, err := cfg.ipPolicy()
	if err != nil {
		log.Fatal(err)
	}

	botPolicy, err := cfg.Bot.Compile()
	if err != nil {
		log.Fatal(err)
	}

	var allowlist []netip.Prefix
	if cfg.Allowlist != "" {
		allowlist, err = waf.LoadAllowlist(cfg.Allowlist)
		if err != nil {
			log.Fatal(err)
		}
	}
	if checking {
		fmt.Println("WAF configuration OK")
		return
	}

	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var onBan func(netip.Addr, time.Duration)
	if cfg.NFTSet != "" {
		onBan, err = startNFTables(stop, cfg.NFTTable, cfg.NFTSet, cfg.NFTQueueSize)
		if err != nil {
			log.Fatal(err)
		}
	}
	listener, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()

	handler := waf.NewHandler(allowlist, onBan, cfg.Bot.Enabled, policy, botPolicy)
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				handler.ReapIdle()
			case <-stop.Done():
				return
			}
		}
	}()
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/info" {
				serveInfo(w, r, cfg)
				return
			}
			handler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: requestHeaderTimeout,
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		log.Fatal(err)
	case <-stop.Done():
	}
	shutdown, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()
	if err := server.Shutdown(shutdown); err != nil {
		log.Fatal(err)
	}
}
