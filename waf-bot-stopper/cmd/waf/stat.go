// This file implements the local `stat` command.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"waf-script/internal/waf"
)

func runStat(args []string) error {
	flags := flag.NewFlagSet("stat", flag.ContinueOnError)
	socket := flags.String("socket", "", "WAF Unix socket path")
	fromText := flags.String("from", "", "inclusive RFC3339 start time")
	toText := flags.String("to", "", "exclusive RFC3339 end time")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *socket == "" {
		return errors.New("usage: logban stat -socket PATH -from TIME -to TIME")
	}
	from, err := time.Parse(time.RFC3339, *fromText)
	if err != nil {
		return fmt.Errorf("invalid -from time: %w", err)
	}
	to, err := time.Parse(time.RFC3339, *toText)
	if err != nil || !from.Before(to) {
		return errors.New("-to must be a valid RFC3339 time after -from")
	}
	query := url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
	}}
	defer transport.CloseIdleConnections()
	client := http.Client{Timeout: 10 * time.Second, Transport: transport}
	req, err := http.NewRequest(http.MethodGet, "http://waf/stat?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("query WAF statistics: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		return fmt.Errorf("WAF statistics returned %s: %s", response.Status, body)
	}
	var report waf.RequestStatsReport
	if err := json.NewDecoder(response.Body).Decode(&report); err != nil {
		return fmt.Errorf("decode WAF statistics: %w", err)
	}
	printStat(report)
	return nil
}

func printStat(report waf.RequestStatsReport) {
	fmt.Fprintf(os.Stdout, "Interval [%s, %s); observed [%s, %s); partial=%t; retained=%d\n",
		report.From, report.To, report.ObservedFrom, report.ObservedTo, report.Partial, report.Retained)
	fmt.Fprintf(os.Stdout, "Total %d; pending %d; cancelled %d; new bans %d; active bans %d\n",
		report.Total, report.Pending, report.Cancelled, report.NewBanCount, report.ActiveBanCount)
	printCounts("Outcomes", report.Outcomes)
	printCounts("Rules", report.Rules)
	for _, ranking := range []struct {
		title string
		ips   []waf.IPStat
	}{
		{"Top 20 by total", report.TopTotal},
		{"Top 20 by PASS", report.TopPass},
		{"Top 20 by refusals", report.TopRefusals},
	} {
		fmt.Fprintln(os.Stdout, ranking.title)
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "IP\tTOTAL\tPASS\tREFUSALS")
		for _, ip := range ranking.ips {
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", ip.IP, ip.Total, ip.Pass, ip.Refusals)
		}
		_ = w.Flush()
	}
	if len(report.NewBans) != 0 {
		fmt.Fprintln(os.Stdout, "New bans (IP\tSTARTED\tEXPIRES)")
		for _, ban := range report.NewBans {
			fmt.Fprintf(os.Stdout, "%s\t%s\t%s\n", ban.IP, ban.StartedAt.Format(time.RFC3339Nano), ban.ExpiresAt.Format(time.RFC3339Nano))
		}
	}
	if len(report.ActiveBans) != 0 {
		fmt.Fprintln(os.Stdout, "Active bans (IP\tEXPIRES)")
		for _, ban := range report.ActiveBans {
			fmt.Fprintf(os.Stdout, "%s\t%s\n", ban.IP, ban.ExpiresAt.Format(time.RFC3339Nano))
		}
	}
}

func printCounts(title string, counts map[string]int) {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	fmt.Fprintf(os.Stdout, "%s:", title)
	for _, key := range keys {
		fmt.Fprintf(os.Stdout, " %s=%d", key, counts[key])
	}
	fmt.Fprintln(os.Stdout)
}
