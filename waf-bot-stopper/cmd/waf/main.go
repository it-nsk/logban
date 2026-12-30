// Command waf owns the process lifecycle and serves HTTP on a Unix socket.
package main

import (
	"context"
	"flag"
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
	if len(os.Args) > 1 && os.Args[1] == "stat" {
		if err := runStat(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	socket := flag.String("socket", "", "Unix socket path in a directory restricted to the WAF and Nginx")
	allowlistPath := flag.String("allowlist", "", "IPv4 allowlist file")
	botLimits := flag.Bool("bot-limits", false, "Enable User-Agent bot quotas")
	nftSet := flag.String("nft-set", "", "Existing IPv4 timeout set in the inet waf table")
	flag.Parse()
	if *socket == "" || flag.NArg() != 0 {
		log.Fatal("usage: waf -socket PATH")
	}

	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var allowlist []netip.Prefix
	if *allowlistPath != "" {
		var err error
		allowlist, err = waf.LoadAllowlist(*allowlistPath)
		if err != nil {
			log.Fatal(err)
		}
	}
	var onBan func(netip.Addr, time.Duration)
	if *nftSet != "" {
		var err error
		onBan, err = startNFTables(stop, *nftSet)
		if err != nil {
			log.Fatal(err)
		}
	}
	listener, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()

	handler := waf.NewHandler(allowlist, onBan, *botLimits)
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
		Handler:           handler,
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
