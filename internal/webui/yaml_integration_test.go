package webui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/it-nsk/logban/internal/configservice"
	"github.com/it-nsk/logban/internal/storage"
	"github.com/it-nsk/logban/internal/webcontrol"
)

func TestYAMLConfigAndDashboardThroughAuthenticatedUI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	dbPath := filepath.Join(dir, "db.sqlite")
	sample, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, sample, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	reader, err := storage.OpenReader(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	socket := filepath.Join(dir, "daemon.sock")
	ready := make(chan struct{})
	svc := &webcontrol.Service{Ready: ready, Config: &configservice.Service{Path: cfgPath}, Stats: reader, YAML: true, Status: webcontrol.Status{StartedAt: time.Now()}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- webcontrol.Serve(ctx, socket, svc) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("socket startup: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("socket startup timeout")
	}
	ui := fixtureServer(t)
	ui.backend = webcontrol.NewClient(socket)
	cookie, session := loginAs(t, ui, "admin")
	got := request(ui, "GET", "/api/config", "", cookie, "", ui.origin.String())
	if got.Code != 200 {
		t.Fatalf("config %d %s", got.Code, got.Body.String())
	}
	var state struct {
		Config struct {
			Revision string               `json:"revision"`
			Rules    []configservice.Rule `json:"rules"`
		} `json:"config"`
	}
	if err = json.Unmarshal(got.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Config.Rules) != 1 || state.Config.Rules[0].Threshold != 8 {
		t.Fatalf("config projection: %+v", state.Config)
	}
	dash := request(ui, "GET", "/api/dashboard?from=1700000000&to=1700003600", "", cookie, "", ui.origin.String())
	if dash.Code != 200 {
		t.Fatalf("dashboard %d %s", dash.Code, dash.Body.String())
	}
	payload := `{"revision":"` + state.Config.Revision + `","rules":{"site-soft":{"threshold":11,"window":"15s"}}}`
	saved := request(ui, "PUT", "/api/config/rules", payload, cookie, session.CSRF, ui.origin.String())
	if saved.Code != 200 {
		t.Fatalf("save %d %s", saved.Code, saved.Body.String())
	}
	stale := request(ui, "PUT", "/api/config/rules", payload, cookie, session.CSRF, ui.origin.String())
	if stale.Code != 409 {
		t.Fatalf("stale save status=%d body=%s", stale.Code, stale.Body.String())
	}
	reread, err := (&configservice.Service{Path: cfgPath}).ReadYAML09()
	if err != nil {
		t.Fatal(err)
	}
	if len(reread.Rules) != 1 || reread.Rules[0].Threshold != 11 || reread.Rules[0].Window != "15s" {
		t.Fatalf("saved rule: %+v", reread.Rules)
	}
	cancel()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("webcontrol did not stop")
	}
}
