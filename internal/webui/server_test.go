package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/challengeadmin"
	"github.com/it-nsk/logban/internal/configservice"
	"github.com/it-nsk/logban/internal/storage"
	"github.com/it-nsk/logban/internal/webauth"
	"github.com/it-nsk/logban/internal/webcontrol"
)

type testBackend struct {
	config     *configservice.Service
	stats      *storage.Reader
	reconciles int
}

func configserviceStringSlice(values ...string) *[]string { return &values }

func (b *testBackend) Dashboard(ctx context.Context, from, to time.Time, before int64, limit int) (storage.Dashboard, error) {
	return b.stats.Dashboard(ctx, from, to, before, limit)
}
func (b *testBackend) DetectionPage(ctx context.Context, from, to time.Time, before int64, limit int) (storage.DetectionPage, error) {
	return b.stats.DetectionPage(ctx, from, to, before, limit)
}
func (b *testBackend) ChallengeStatus(context.Context) (challengeadmin.Status, error) {
	return challengeadmin.Status{Health: "ready", MetricsHealth: "ready"}, nil
}
func (b *testBackend) SoftBlocks(ctx context.Context, limit int) ([]storage.SoftBlockLease, error) {
	return b.stats.ActiveSoftBlocks(ctx, time.Now(), limit)
}
func (b *testBackend) ChallengeMetrics(context.Context, time.Time, time.Time, int) ([]challengeadmin.Metric, error) {
	return []challengeadmin.Metric{{Site: "main", Reason: "issued", Count: 3}}, nil
}
func (b *testBackend) ReconcileBlocks(context.Context) error                            { b.reconciles++; return nil }
func (b *testBackend) Unblock(context.Context, netip.Addr) error                        { return nil }
func (b *testBackend) ManualBlock(context.Context, netip.Addr, string, time.Time) error { return nil }

func TestReconcileBlocksIsAdminOnly(t *testing.T) {
	s := fixtureServer(t)
	viewer, viewerSession := loginAs(t, s, "viewer")
	if w := request(s, "POST", "/api/blocks/reconcile", "", viewer, viewerSession.CSRF, s.origin.String()); w.Code != http.StatusForbidden {
		t.Fatalf("viewer status=%d body=%s", w.Code, w.Body.String())
	}
	admin, adminSession := loginAs(t, s, "admin")
	if w := request(s, "POST", "/api/blocks/reconcile", "", admin, adminSession.CSRF, s.origin.String()); w.Code != http.StatusOK {
		t.Fatalf("admin status=%d body=%s", w.Code, w.Body.String())
	}
	if got := s.backend.(*testBackend).reconciles; got != 1 {
		t.Fatalf("reconciles=%d", got)
	}
}

func TestChallengeAPIRequiresSessionAndAllowsViewer(t *testing.T) {
	s := fixtureServer(t)
	if w := request(s, "GET", "/api/challenge/metrics", "", nil, "", ""); w.Code != 401 {
		t.Fatalf("anonymous status %d", w.Code)
	}
	viewer, _ := loginAs(t, s, "viewer")
	for _, path := range []string{"/api/challenge/status", "/api/challenge/metrics", "/api/soft-blocks"} {
		w := request(s, "GET", path, "", viewer, "", "")
		if w.Code != 200 {
			t.Fatalf("%s status=%d body=%s", path, w.Code, w.Body.String())
		}
	}
	if w := request(s, "GET", "/api/challenge/metrics?from=0&to=9999999&limit=1001", "", viewer, "", ""); w.Code != 400 {
		t.Fatalf("invalid query status=%d", w.Code)
	}
}

func TestSoftBlockCookieTTLAdminOnly(t *testing.T) {
	s := fixtureServer(t)
	backend := s.backend.(*testBackend)
	data := `{"log_sources":{"web":{"path":"/tmp/web.log","format":"nginx_custom","log_format":"$remote_addr [$time_local] \"$request\" $status $antiddos_response_origin"}},"database_path":"/tmp/stats.sqlite","block_mode":"soft_block","soft_block":{"cookie_ttl":"30m","sites":{"main":{"hosts":["example.test"],"log_sources":["web"]}}},"engine":{"rules":[{"id":"home","log_source":"web","path_regex":"^/$","window":"5s","threshold":5,"group_by":"ip"}]}}`
	if err := os.WriteFile(backend.config.Path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := backend.config.Read()
	if err != nil {
		t.Fatal(err)
	}
	update, _ := json.Marshal(map[string]any{"revision": doc.Revision, "cookie_ttl": "45m"})
	viewer, viewerSession := loginAs(t, s, "viewer")
	if w := request(s, "PUT", "/api/config/rules", string(update), viewer, viewerSession.CSRF, s.origin.String()); w.Code != 403 {
		t.Fatalf("viewer status=%d", w.Code)
	}
	admin, adminSession := loginAs(t, s, "admin")
	if w := request(s, "PUT", "/api/config/rules", string(update), admin, adminSession.CSRF, s.origin.String()); w.Code != 200 || !strings.Contains(w.Body.String(), `"cookie_ttl":"45m"`) {
		t.Fatalf("admin status=%d body=%s", w.Code, w.Body.String())
	}
}
func (b *testBackend) Config(context.Context) (webcontrol.ConfigState, error) {
	document, err := b.config.Read()
	if err != nil {
		document, err = b.config.ReadYAML09()
		if err != nil {
			return webcontrol.ConfigState{}, err
		}
	}
	restart := false
	return webcontrol.ConfigState{Config: document, DaemonAvailable: true, RestartRequired: &restart}, nil
}
func (b *testBackend) ConfigPreview(context.Context) (configservice.YAMLPreview, error) {
	return configservice.YAMLPreview{Format: "yaml09", Revision: "preview-revision", Sources: []configservice.YAMLPreviewSource{}, Rules: []configservice.YAMLPreviewRule{}, Actions: []configservice.YAMLPreviewAction{}}, nil
}
func (b *testBackend) ReadYAMLDocument(context.Context) (configservice.YAMLDocument, error) {
	if document, err := b.config.ReadYAMLDocument(); err == nil {
		return document, nil
	}
	return configservice.YAMLDocument{Revision: "yaml-revision", Content: "system: {}\n"}, nil
}
func (b *testBackend) SaveYAMLDocument(_ context.Context, update configservice.YAMLDocumentUpdate) (configservice.YAMLPreview, error) {
	if update.Revision != "yaml-revision" {
		return configservice.YAMLPreview{}, &webcontrol.RemoteError{Status: http.StatusConflict, Message: "stale YAML revision"}
	}
	return configservice.YAMLPreview{Format: "yaml09", Revision: "yaml-updated"}, nil
}
func (b *testBackend) SaveYAML09Rule(_ context.Context, ruleID string, _ configservice.YAML09RuleUpdate) (configservice.YAMLPreview, error) {
	if ruleID == "home" {
		return configservice.YAMLPreview{Format: "yaml09", Revision: "updated-revision"}, nil
	}
	return configservice.YAMLPreview{}, &webcontrol.RemoteError{Status: http.StatusBadRequest, Message: "unknown YAML rule"}
}
func (b *testBackend) SaveRules(_ context.Context, update configservice.Update) (webcontrol.ConfigState, error) {
	document, err := b.config.Save(update)
	if err != nil {
		status := 400
		if errors.Is(err, configservice.ErrConflict) {
			status = 409
		}
		return webcontrol.ConfigState{}, &webcontrol.RemoteError{Status: status, Message: err.Error()}
	}
	restart := true
	return webcontrol.ConfigState{Config: document, DaemonAvailable: true, RestartRequired: &restart}, nil
}

func fixtureServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	dbPath := filepath.Join(dir, "stats.sqlite")
	b, _ := json.Marshal(map[string]any{"log_file": "/tmp/access.log", "database_path": dbPath})
	os.WriteFile(path, b, 0600)
	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	stats, err := storage.OpenReader(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stats.Close() })
	auth, err := webauth.Open(filepath.Join(dir, "users.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	for _, role := range []string{"admin", "viewer"} {
		if err := auth.Add(context.Background(), role, "long-enough-password", role); err != nil {
			t.Fatal(err)
		}
	}
	backend := &testBackend{config: &configservice.Service{Path: path}, stats: stats}
	s, err := New(Options{Listen: "127.0.0.1:8080", Origin: "http://127.0.0.1:8080"}, auth, backend, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func request(s *Server, method, path, body string, cookie *http.Cookie, csrf, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func loginAs(t *testing.T, s *Server, username string) (*http.Cookie, webauth.Session) {
	t.Helper()
	w := request(s, "POST", "/api/login", `{"username":"`+username+`","password":"long-enough-password"}`, nil, "", s.origin.String())
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var session webauth.Session
	json.Unmarshal(w.Body.Bytes(), &session)
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe cookie")
	}
	return c, session
}
func TestWebAuthenticationRolesAndWhitelist(t *testing.T) {
	s := fixtureServer(t)
	if w := request(s, "GET", "/api/dashboard", "", nil, "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request(s, "GET", "/api/dashboard/detections", "", nil, "", ""); w.Code != 401 {
		t.Fatal("detection page should require authentication", w.Code)
	}
	viewer, vs := loginAs(t, s, "viewer")
	for _, path := range []string{"/api/session", "/api/dashboard", "/api/dashboard/detections?from=1700000000&to=1700003600", "/api/config", "/api/config/preview"} {
		if w := request(s, "GET", path, "", viewer, "", ""); w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	if w := request(s, "GET", "/api/config/yaml", "", viewer, "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("viewer read full YAML document: %d", w.Code)
	}
	patchBody := `{"revision":"revision","patch":{"block_permanent":false}}`
	if w := request(s, "PUT", "/api/config/rules/home", patchBody, viewer, vs.CSRF, s.origin.String()); w.Code != http.StatusForbidden {
		t.Fatalf("viewer edited YAML rule: %d %s", w.Code, w.Body.String())
	}
	if w := request(s, "GET", "/api/dashboard/detections?from=nope&to=1700003600", "", viewer, "", ""); w.Code != 400 {
		t.Fatal("invalid detection range should be rejected", w.Code)
	}
	if w := request(s, "GET", "/api/users", "", viewer, "", ""); w.Code != 403 {
		t.Fatal("viewer sees users")
	}
	d, _ := s.backend.(*testBackend).config.Read()
	regex := "^/admin$"
	update := configservice.Update{
		Revision:  d.Revision,
		IgnoreIPs: configserviceStringSlice("192.0.2.1", "2001:db8::/32"),
		Rules:     map[string]configservice.RuleUpdate{"homepage": {PathRegex: &regex}},
	}
	body, _ := json.Marshal(update)
	if w := request(s, "PUT", "/api/config/rules", string(body), viewer, vs.CSRF, s.origin.String()); w.Code != 403 {
		t.Fatal("viewer changed config")
	}
	admin, as := loginAs(t, s, "admin")
	if w := request(s, "GET", "/api/config/yaml", "", admin, "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"content"`) {
		t.Fatalf("admin YAML document read: %d %s", w.Code, w.Body.String())
	}
	if w := request(s, "PUT", "/api/config/yaml", `{"revision":"yaml-revision","content":"system: {}\n"}`, admin, as.CSRF, s.origin.String()); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "yaml-updated") {
		t.Fatalf("admin YAML document save: %d %s", w.Code, w.Body.String())
	}
	largeYAML, _ := json.Marshal(configservice.YAMLDocumentUpdate{Revision: "yaml-revision", Content: strings.Repeat("#", 140<<10)})
	if w := request(s, "PUT", "/api/config/yaml", string(largeYAML), admin, as.CSRF, s.origin.String()); w.Code != http.StatusOK {
		t.Fatalf("YAML editor rejected a document larger than the generic JSON limit: %d %s", w.Code, w.Body.String())
	}
	if w := request(s, "PUT", "/api/config/yaml", `{"revision":"stale","content":"system: {}\n"}`, admin, as.CSRF, s.origin.String()); w.Code != http.StatusConflict {
		t.Fatalf("stale YAML document accepted: %d %s", w.Code, w.Body.String())
	}
	if w := request(s, "PUT", "/api/config/rules/home", patchBody, admin, as.CSRF, s.origin.String()); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "updated-revision") {
		t.Fatalf("admin YAML rule edit: %d %s", w.Code, w.Body.String())
	}
	for _, headers := range [][2]string{{"", s.origin.String()}, {as.CSRF, "http://evil.test"}, {as.CSRF, ""}} {
		if w := request(s, "PUT", "/api/config/rules", string(body), admin, headers[0], headers[1]); w.Code != 403 {
			t.Fatal("CSRF bypass")
		}
	}
	if w := request(s, "PUT", "/api/config/rules", string(body), admin, as.CSRF, s.origin.String()); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(s, "PUT", "/api/config/rules", string(body), admin, as.CSRF, s.origin.String()); w.Code != 409 {
		t.Fatal("lost update allowed")
	}
	d, _ = s.backend.(*testBackend).config.Read()
	update.Revision = d.Revision
	update.IgnoreIPs = configserviceStringSlice("not-an-ip")
	body, _ = json.Marshal(update)
	if w := request(s, "PUT", "/api/config/rules", string(body), admin, as.CSRF, s.origin.String()); w.Code != 400 {
		t.Fatal("invalid IP accepted")
	}
	w := request(s, "GET", "/api/users", "", admin, "", "")
	if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("password")) {
		t.Fatal("users response", w.Body.String())
	}
	if w := request(s, "POST", "/api/logout", "{}", admin, as.CSRF, s.origin.String()); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request(s, "GET", "/api/session", "", admin, "", ""); w.Code != 401 {
		t.Fatal("logout did not revoke")
	}
}
func TestHostOriginAndLoginThrottling(t *testing.T) {
	s := fixtureServer(t)
	r := httptest.NewRequest("GET", "http://evil.test/api/session", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("Host not checked")
	}
	for i := 0; i < 10; i++ {
		if !s.throttle("user:admin", 10, time.Now()) {
			t.Fatal("unexpected throttle")
		}
	}
	w = request(s, "POST", "/api/login", `{"username":"admin","password":"long-enough-password"}`, nil, "", s.origin.String())
	if w.Code != 429 {
		t.Fatal("login not throttled", w.Code)
	}
	w = request(s, "POST", "/api/login", `{}`, nil, "", "http://evil.test")
	if w.Code != 403 {
		t.Fatal("login CSRF")
	}
}
func TestSecureOriginAndOptions(t *testing.T) {
	for _, o := range []Options{{Listen: "0.0.0.0:8080", Origin: "http://127.0.0.1:8080"}, {Listen: "127.0.0.1:8080", Origin: "http://example.org"}, {Listen: "127.0.0.1:8080", Origin: "https://example.org/path"}} {
		if ValidateOptions(o) == nil {
			t.Fatal("unsafe options accepted")
		}
	}
	s := fixtureServer(t)
	s.origin.Scheme = "https"
	c, _ := loginAs(t, s, "admin")
	if !c.Secure {
		t.Fatal("HTTPS cookie not Secure")
	}
}

func TestMissingDaemonSocketReturnsUnavailableWithoutLosingSession(t *testing.T) {
	s := fixtureServer(t)
	cookie, session := loginAs(t, s, "admin")
	s.backend = webcontrol.NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	for _, path := range []string{"/api/dashboard", "/api/config"} {
		w := request(s, "GET", path, "", cookie, "", "")
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "missing.sock") {
			t.Fatalf("%s: status=%d body=%s", path, w.Code, w.Body.String())
		}
	}
	w := request(s, "PUT", "/api/config/rules", `{}`, cookie, session.CSRF, s.origin.String())
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("save while daemon unavailable: %d %s", w.Code, w.Body.String())
	}
	if w := request(s, "GET", "/api/session", "", cookie, "", ""); w.Code != http.StatusOK {
		t.Fatalf("daemon outage revoked independent web session: %d", w.Code)
	}
}

func TestHistoricalJobsRequireExplicitStartupBoundary(t *testing.T) {
	s := fixtureServer(t)
	admin, session := loginAs(t, s, "admin")
	if w := request(s, "GET", "/api/history/jobs", "", admin, "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("GET disabled history jobs = %d: %s", w.Code, w.Body.String())
	}
	if w := request(s, "POST", "/api/history/jobs", `{"source_id":"web","directory":"/tmp","name_regex":".*"}`, admin, session.CSRF, s.origin.String()); w.Code != http.StatusNotFound {
		t.Fatalf("POST disabled history jobs = %d: %s", w.Code, w.Body.String())
	}
}

func TestLoginRememberCookie(t *testing.T) {
	s := fixtureServer(t)
	for _, remember := range []bool{false, true} {
		payload, _ := json.Marshal(map[string]any{"username": "admin", "password": "long-enough-password", "remember": remember})
		w := request(s, "POST", "/api/login", string(payload), nil, "", s.origin.String())
		if w.Code != 200 {
			t.Fatalf("login: %d %s", w.Code, w.Body.String())
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || (cookies[0].MaxAge > 0) != remember {
			t.Fatalf("unexpected cookie lifetime for remember=%v: %v", remember, cookies)
		}
		if !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
			t.Fatal("cookie protections missing")
		}
	}
}

func TestAutomaticRuleRecalculationWithoutPriorAnalysis(t *testing.T) {
	for _, source := range []string{"default", "website"} {
		t.Run(source, func(t *testing.T) {
			base := fixtureServer(t)
			backend := base.backend.(*testBackend)
			dir := t.TempDir()
			logPath := filepath.Join(dir, "access.log")
			document := map[string]any{
				"engine": map[string]any{"rules": []map[string]any{{
					"id": "homepage", "log_source": source, "path_regex": "^/$",
					"window": "5s", "threshold": 2, "group_by": "ip",
				}}},
			}
			if source == "default" {
				document["log_file"] = logPath
			} else {
				document["log_sources"] = map[string]string{source: logPath, "other": filepath.Join(dir, "other.log")}
				engine := document["engine"].(map[string]any)
				engine["rules"] = append(engine["rules"].([]map[string]any), map[string]any{
					"id": "other-rule", "log_source": "other", "path_regex": "^/$",
					"window": "5s", "threshold": 2, "group_by": "ip",
				})
			}
			raw, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(backend.config.Path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			line := []byte("192.0.2.1 - - [01/Jan/2024:00:00:05 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"test\"\n")
			if err := os.WriteFile(logPath+".1", line, 0600); err != nil {
				t.Fatal(err)
			}
			// The archive preview has zero malformed rows, while the live
			// snapshot contributes one. The UI should still show the result.
			if err := os.WriteFile(logPath, append(line, []byte("malformed active log line\n")...), 0600); err != nil {
				t.Fatal(err)
			}
			s, err := New(Options{Listen: "127.0.0.1:8080", Origin: base.origin.String(),
				UsersDB: filepath.Join(dir, "users.sqlite"), HistoryAuto: true},
				base.auth, backend, base.logger)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := backend.Config(context.Background()); err != nil {
				t.Fatal(err)
			}
			admin, session := loginAs(t, s, "admin")
			if len(s.history.list()) != 0 {
				t.Fatal("expected an empty history")
			}
			w := request(s, "GET", "/api/history/rewrite-status", "", admin, "", "")
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"homepage":{"ready":true}`) {
				t.Fatalf("status: %d %s", w.Code, w.Body.String())
			}
			w = request(s, "POST", "/api/history/rules/homepage/rewrite", "{}", admin, session.CSRF, s.origin.String())
			if w.Code != http.StatusAccepted {
				t.Fatalf("start: %d %s", w.Code, w.Body.String())
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				job := s.history.list()[0]
				switch job.State {
				case "published":
					if job.Result == nil || job.Result.Parsed != 2 || job.Result.Malformed != 1 || job.Result.Detections != 1 || job.LivePublished {
						t.Fatalf("unexpected result: %+v", job)
					}
					return
				case "failed", "cancelled":
					t.Fatalf("recalculation failed: %+v", job)
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("recalculation did not complete")
		})
	}
}

func TestManagedHistoryWorkFailureKeepsPanelAvailable(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprint("fallback=", fallback), func(t *testing.T) {
			base := fixtureServer(t)
			dir := t.TempDir()
			blocked := filepath.Join(dir, "blocked")
			if err := os.WriteFile(blocked, nil, 0600); err != nil {
				t.Fatal(err)
			}
			usersPath := filepath.Join(dir, "users.sqlite")
			if !fallback {
				usersPath = filepath.Join(blocked, "users.sqlite")
			}
			s, err := New(Options{Listen: "127.0.0.1:8080", Origin: base.origin.String(),
				UsersDB: usersPath, HistoryConfig: filepath.Join(dir, "snapshot.json"),
				HistoryRoots: []string{dir}, HistoryOutputDir: filepath.Join(dir, "results"),
				HistoryWorkDir: filepath.Join(blocked, "work")}, base.auth, base.backend, base.logger)
			if err != nil {
				t.Fatal(err)
			}
			if fallback {
				if s.history == nil || s.history.workDir != filepath.Join(dir, "history", "work") {
					t.Fatalf("private history work directory not selected: %v", s.historyError)
				}
			} else if s.history != nil || s.historyError == nil {
				t.Fatal("expected historical analysis disabled with an explanation")
			}
			admin, _ := loginAs(t, s, "admin")
			if w := request(s, "GET", "/api/session", "", admin, "", ""); w.Code != http.StatusOK {
				t.Fatalf("panel session unavailable: %d %s", w.Code, w.Body.String())
			}
			if !fallback {
				w := request(s, "GET", "/api/history/rewrite-status", "", admin, "", "")
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Не удалось подготовить исторический анализ") {
					t.Fatalf("missing explanation: %d %s", w.Code, w.Body.String())
				}
			}
		})
	}
}
