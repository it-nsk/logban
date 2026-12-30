// Tests the WAF from its HTTP entry point.
package tests

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"waf-script/internal/waf"
)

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
		h := waf.NewHandler([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil, false)
		start := time.Now()
		for i := 0; i < 32; i++ {
			if response := checkWAF(h, "192.0.2.1", "/", "curl"); response.Header().Get("X-Accel-Redirect") != "@waf_php" {
				t.Fatal("allowlisted IP did not pass")
			}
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
		if response := checkWAF(h, "2001:db8::1", "/", "Chrome"); response.Code != 400 {
			t.Fatalf("invalid client metadata: %d", response.Code)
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
		}, false)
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
	})
}

func TestWAFBotLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := waf.NewHandler(nil, nil, true)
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
