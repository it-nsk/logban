// Tests the WAF from its HTTP entry point.
package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"testing/synctest"
	"time"

	"waf-script/internal/waf"
)

var testIPPolicy = waf.IPPolicy{MaxIPs: 100_000, Observation: time.Second, BanDuration: time.Hour, Threshold: 21, Window: 10 * time.Second, Path: regexp.MustCompile("^/$")}

func defaultBotPolicy(t *testing.T) waf.BotPolicy {
	t.Helper()
	policy, err := waf.DefaultBotConfig().Compile()
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func checkWAF(h http.Handler, ip, path, agent string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, "/check", nil)
	request.Header.Set("X-WAF-Client-IP", ip)
	request.Header.Set("X-WAF-Path", path)
	request.Header.Set("User-Agent", agent)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	return response
}

func TestWAFNewIPAndAllowlist(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := waf.NewHandler([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil, false, testIPPolicy, waf.BotPolicy{})
		start := time.Now()
		for i := 0; i < 32; i++ {
			if response := checkWAF(h, "192.0.2.1", "/", "curl"); response.Header().Get("X-Accel-Redirect") != "@waf_php" {
				t.Fatal("allowlisted IP did not pass")
			}
		}
		if response := checkWAF(h, "::ffff:192.0.2.1", "/", "curl"); response.Code != 200 || !time.Now().Equal(start) {
			t.Fatal("IPv4-mapped allowlisted IP did not pass immediately")
		}
		if !time.Now().Equal(start) {
			t.Fatal("allowlisted IP waited")
		}
		response := checkWAF(h, "198.51.100.1", "/", "Chrome")
		if response.Code != 200 || response.Header().Get("X-Accel-Redirect") != "@waf_php" || time.Since(start) != time.Second {
			t.Fatalf("new IP: response=%d elapsed=%v", response.Code, time.Since(start))
		}
		if response := checkWAF(h, "198.51.100.1", "/other", "Chrome"); response.Code != 200 || time.Since(start) != time.Second {
			t.Fatalf("known IP: response=%d elapsed=%v", response.Code, time.Since(start))
		}
		if response := checkWAF(h, "::ffff:198.51.100.1", "/other", "Chrome"); response.Code != 200 || time.Since(start) != time.Second {
			t.Fatalf("IPv4-mapped known IP: response=%d elapsed=%v", response.Code, time.Since(start))
		}
		for i := 0; i < 32; i++ {
			if response := checkWAF(h, "198.51.100.1", "/other", "crawlbot"); response.Code != 200 {
				t.Fatalf("DDoS-only mode applied rate limit: %d", response.Code)
			}
		}
	})
}

func TestWAFBanDuringInitialWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bans := 0
		h := waf.NewHandler(nil, func(ip netip.Addr, duration time.Duration) {
			bans++
			if ip.String() != "198.51.100.1" || duration != time.Hour {
				t.Errorf("ban action: %s for %v", ip, duration)
			}
		}, false, testIPPolicy, waf.BotPolicy{})
		start := time.Now()
		responses := make(chan int, 20)
		for i := 0; i < 20; i++ {
			go func() { responses <- checkWAF(h, "198.51.100.1", "/", "Chrome").Code }()
		}
		synctest.Wait()
		if response := checkWAF(h, "198.51.100.1", "/", "Chrome"); response.Code != 503 {
			t.Fatalf("21st root request: %d", response.Code)
		}
		for i := 0; i < 20; i++ {
			if status := <-responses; status != 503 {
				t.Fatalf("waiting request passed: %d", status)
			}
		}
		if response := checkWAF(h, "198.51.100.1", "/other", "Chrome"); response.Code != 503 || bans != 1 || !time.Now().Equal(start) {
			t.Fatalf("active ban: response=%d actions=%d elapsed=%v", response.Code, bans, time.Since(start))
		}
		if response := checkWAF(h, "::ffff:198.51.100.1", "/other", "Chrome"); response.Code != 503 || bans != 1 {
			t.Fatalf("IPv4-mapped active ban: response=%d actions=%d", response.Code, bans)
		}
	})
}

func TestWAFNativeIPv6PassAndStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bans := 0
		h := waf.NewHandler(nil, func(netip.Addr, time.Duration) { bans++ }, true, testIPPolicy, defaultBotPolicy(t))
		start := time.Now()
		for i := 0; i < 25; i++ {
			response := checkWAF(h, "2001:db8::1", "/", "Chrome")
			if response.Code != 200 || response.Header().Get("X-Accel-Redirect") != "@waf_php" || !time.Now().Equal(start) {
				t.Fatalf("IPv6 request %d: code=%d elapsed=%v", i+1, response.Code, time.Since(start))
			}
		}
		if bans != 0 {
			t.Fatalf("IPv6 requests started %d bans", bans)
		}
		for _, metadata := range [][2]string{{"not-an-ip", "/"}, {"192.0.2.2", "relative"}} {
			if response := checkWAF(h, metadata[0], metadata[1], "Chrome"); response.Code != 400 {
				t.Fatalf("invalid client metadata %v: %d", metadata, response.Code)
			}
		}
		query := url.Values{
			"from": {start.Add(-time.Second).Format(time.RFC3339Nano)},
			"to":   {time.Now().Add(time.Second).Format(time.RFC3339Nano)},
		}
		request := httptest.NewRequest(http.MethodGet, "/stat?"+query.Encode(), nil)
		stats := httptest.NewRecorder()
		h.ServeHTTP(stats, request)
		var report struct {
			Outcomes map[string]int `json:"outcomes"`
			TopTotal []struct {
				IP string `json:"ip"`
			} `json:"top_total"`
			TopPass []struct {
				IP string `json:"ip"`
			} `json:"top_pass"`
			TopRefusals []struct {
				IP string `json:"ip"`
			} `json:"top_refusals"`
		}
		if stats.Code != http.StatusOK || json.Unmarshal(stats.Body.Bytes(), &report) != nil {
			t.Fatalf("statistics response: code=%d body=%s", stats.Code, stats.Body.String())
		}
		if report.Outcomes["PASS"] != 25 || report.Outcomes["400"] != 2 || len(report.TopTotal) != 2 || len(report.TopPass) != 1 || len(report.TopRefusals) != 1 || report.TopTotal[0].IP != "2001:db8::1" || report.TopTotal[1].IP != "192.0.2.2" || report.TopPass[0].IP != "2001:db8::1" || report.TopRefusals[0].IP != "192.0.2.2" {
			t.Fatalf("IPv6 statistics: outcomes=%v top=%v", report.Outcomes, report.TopTotal)
		}
	})
}

func TestWAFBotLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := waf.NewHandler(nil, nil, true, testIPPolicy, defaultBotPolicy(t))
		for i := 0; i < 2; i++ {
			if response := checkWAF(h, "198.51.100.1", "/asset", "curl"); response.Code != 200 {
				t.Fatalf("bot request %d: %d", i+1, response.Code)
			}
		}
		if response := checkWAF(h, "198.51.100.1", "/asset", "curl"); response.Code != 429 || response.Header().Get("Retry-After") != "60" {
			t.Fatalf("bot cap: response=%d retry=%s", response.Code, response.Header().Get("Retry-After"))
		}
	})
}

func TestWAFAllowlistFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist")
	if err := os.WriteFile(path, []byte("# comment\n\n192.0.2.1\n198.51.100.7/24 # range\n"), 0600); err != nil {
		t.Fatal(err)
	}
	prefixes, err := waf.LoadAllowlist(path)
	if err != nil || len(prefixes) != 2 || prefixes[0].String() != "192.0.2.1/32" || prefixes[1].String() != "198.51.100.0/24" {
		t.Fatalf("allowlist: %v, %v", prefixes, err)
	}
	if err := os.WriteFile(path, []byte("2001:db8::/32\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := waf.LoadAllowlist(path); err == nil {
		t.Fatal("accepted IPv6 allowlist entry")
	}
}

func TestConfiguredDDoSPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		policy := waf.IPPolicy{
			MaxIPs: 1, Observation: 5 * time.Second, BanDuration: 37 * time.Second,
			Threshold: 2, Window: 8 * time.Second, Path: regexp.MustCompile("^/hot$"),
		}
		var ban time.Duration
		h := waf.NewHandler(nil, func(_ netip.Addr, duration time.Duration) { ban = duration }, false, policy, waf.BotPolicy{})
		const ip = "192.0.2.1"
		start := time.Now()
		for _, path := range []string{"/", "/", "/hot"} {
			if got := checkWAF(h, ip, path, "Chrome").Code; got != 200 {
				t.Fatalf("%s returned %d", path, got)
			}
		}
		if time.Since(start) != 5*time.Second {
			t.Fatalf("observation took %v", time.Since(start))
		}
		if got := checkWAF(h, ip, "/hot", "Chrome").Code; got != 503 || ban != 37*time.Second {
			t.Fatalf("threshold returned %d, ban=%v", got, ban)
		}
		if got := checkWAF(h, "192.0.2.2", "/", "Chrome").Code; got != 503 {
			t.Fatalf("IP beyond capacity returned %d", got)
		}
		time.Sleep(37 * time.Second)
		if got := checkWAF(h, ip, "/hot", "Chrome").Code; got != 200 {
			t.Fatalf("request after ban returned %d", got)
		}
	})
}
