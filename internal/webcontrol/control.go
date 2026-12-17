// Package webcontrol exposes the small, authenticated GUI data surface over a
// local Unix socket. It deliberately has no firewall or arbitrary config API.
package webcontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/it-nsk/logban/internal/action"
	"github.com/it-nsk/logban/internal/challengeadmin"
	"github.com/it-nsk/logban/internal/configservice"
	"github.com/it-nsk/logban/internal/storage"
)

const DefaultSocketPath = "/run/logban/web.sock"

type Status struct {
	ConfigRevision string    `json:"config_revision"`
	StartedAt      time.Time `json:"started_at"`
	BlockMode      string    `json:"block_mode"`
}

type ConfigState struct {
	Config          configservice.Document `json:"config"`
	Daemon          Status                 `json:"daemon"`
	DaemonAvailable bool                   `json:"daemon_available"`
	RestartRequired *bool                  `json:"restart_required"`
	AutoApply       bool                   `json:"auto_apply,omitempty"`
}

type Service struct {
	// Ready closes once the listener has its final permissions and can accept clients.
	Ready           chan<- struct{}
	Config          *configservice.Service
	LogFileOverride string
	Stats           *storage.Reader
	Status          Status
	Challenge       *challengeadmin.Client
	Reconcile       func(context.Context) error
	Unblock         func(context.Context, netip.Addr) action.Result
	ManualBlock     func(context.Context, netip.Addr, string, time.Time) action.Result
	OnConfigSaved   func(context.Context, configservice.Document) error
	ApplyConfig     func()
	YAML            bool
}

func (s *Service) effectiveSources(document configservice.Document) configservice.Document {
	if s.LogFileOverride != "" && len(document.Sources) == 1 && document.Sources[0].ID == "default" {
		document.Sources[0].Path = s.LogFileOverride
	}
	return document
}

func (s *Service) state() (ConfigState, error) {
	read := s.Config.Read
	if s.YAML {
		read = s.Config.ReadYAML09
	}
	document, err := read()
	if err != nil {
		return ConfigState{}, err
	}
	restart := document.Revision != s.Status.ConfigRevision
	return ConfigState{Config: s.effectiveSources(document), Daemon: s.Status, DaemonAvailable: true, RestartRequired: &restart, AutoApply: s.ApplyConfig != nil}, nil
}

func (s *Service) handler() http.Handler {
	mux := http.NewServeMux()
	if s.YAML {
		mux.HandleFunc("GET /v1/config/yaml", func(w http.ResponseWriter, r *http.Request) {
			document, err := s.Config.ReadYAMLDocument()
			if err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			writeJSON(w, http.StatusOK, document)
		})
		mux.HandleFunc("PUT /v1/config/yaml", func(w http.ResponseWriter, r *http.Request) {
			var update configservice.YAMLDocumentUpdate
			if err := decodeYAMLDocumentBody(w, r, &update); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			preview, err := s.Config.SaveYAMLDocument(update)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, configservice.ErrConflict) {
					status = http.StatusConflict
				}
				writeError(w, status, err)
				return
			}
			if preview.Revision != s.Status.ConfigRevision && s.ApplyConfig != nil {
				defer s.ApplyConfig()
			}
			writeJSON(w, http.StatusOK, preview)
		})
		mux.HandleFunc("PUT /v1/config/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
			var update configservice.YAML09RuleUpdate
			if err := decodeBody(w, r, &update); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			preview, err := s.Config.SaveYAML09Rule(r.PathValue("id"), update)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, configservice.ErrConflict) {
					status = http.StatusConflict
				}
				writeError(w, status, err)
				return
			}
			if preview.Revision != s.Status.ConfigRevision && s.ApplyConfig != nil {
				defer s.ApplyConfig()
			}
			writeJSON(w, http.StatusOK, preview)
		})
	}
	mux.HandleFunc("GET /v1/soft-blocks", func(w http.ResponseWriter, r *http.Request) {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q) != 1 || len(q["limit"]) != 1 {
			writeError(w, 400, fmt.Errorf("invalid soft-block query"))
			return
		}
		limit, err := strconv.Atoi(q.Get("limit"))
		if err != nil || limit < 1 || limit > 1000 {
			writeError(w, 400, fmt.Errorf("invalid soft-block limit"))
			return
		}
		rows, err := s.Stats.ActiveSoftBlocks(r.Context(), time.Now(), limit)
		if err != nil {
			writeError(w, 503, fmt.Errorf("soft-block decisions unavailable"))
			return
		}
		writeJSON(w, 200, rows)
	})
	mux.HandleFunc("GET /v1/challenge/status", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			writeError(w, 400, fmt.Errorf("invalid query"))
			return
		}
		if s.Challenge == nil {
			writeError(w, 503, fmt.Errorf("challenge unavailable"))
			return
		}
		status, err := s.Challenge.Status(r.Context())
		if err != nil {
			writeError(w, 503, fmt.Errorf("challenge unavailable"))
			return
		}
		writeJSON(w, 200, status)
	})
	mux.HandleFunc("GET /v1/challenge/metrics", func(w http.ResponseWriter, r *http.Request) {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 3 || len(query["from"]) != 1 || len(query["to"]) != 1 || len(query["limit"]) != 1 {
			writeError(w, 400, fmt.Errorf("invalid metrics query"))
			return
		}
		from, e1 := strconv.ParseInt(query.Get("from"), 10, 64)
		to, e2 := strconv.ParseInt(query.Get("to"), 10, 64)
		limit, e3 := strconv.Atoi(query.Get("limit"))
		start, end := time.Unix(from, 0), time.Unix(to, 0)
		if e1 != nil || e2 != nil || e3 != nil || !end.After(start) || end.Sub(start) > 7*24*time.Hour || limit < 1 || limit > 1000 {
			writeError(w, 400, fmt.Errorf("invalid metrics range or limit"))
			return
		}
		if s.Challenge == nil {
			writeError(w, 503, fmt.Errorf("challenge unavailable"))
			return
		}
		rows, err := s.Challenge.Metrics(r.Context(), start, end, limit)
		if err != nil {
			writeError(w, 503, fmt.Errorf("challenge metrics unavailable"))
			return
		}
		writeJSON(w, 200, rows)
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		state, err := s.state()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, state)
	})
	mux.HandleFunc("GET /v1/config/preview", func(w http.ResponseWriter, r *http.Request) {
		preview, err := s.Config.PreviewYAML09()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, preview)
	})
	mux.HandleFunc("PUT /v1/config/rules", func(w http.ResponseWriter, r *http.Request) {
		var update configservice.Update
		if err := decodeBody(w, r, &update); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		save := s.Config.Save
		if s.YAML {
			save = s.Config.SaveYAML09
		}
		document, err := save(update)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, configservice.ErrConflict) {
				status = http.StatusConflict
			}
			writeError(w, status, err)
			return
		}
		if s.OnConfigSaved != nil {
			if err := s.OnConfigSaved(r.Context(), document); err != nil {
				writeError(w, http.StatusServiceUnavailable, fmt.Errorf("configuration saved but whitelist reconciliation failed: %w", err))
				return
			}
		}
		restart := document.Revision != s.Status.ConfigRevision
		if restart && s.ApplyConfig != nil {
			defer s.ApplyConfig()
		}
		writeJSON(w, http.StatusOK, ConfigState{Config: s.effectiveSources(document), Daemon: s.Status, DaemonAvailable: true, RestartRequired: &restart, AutoApply: s.ApplyConfig != nil})
	})
	mux.HandleFunc("GET /v1/dashboard", func(w http.ResponseWriter, r *http.Request) {
		from, err1 := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
		to, err2 := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
		before, err3 := strconv.ParseInt(defaultValue(r.URL.Query().Get("before"), "0"), 10, 64)
		limit, err4 := strconv.Atoi(defaultValue(r.URL.Query().Get("limit"), "100"))
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid dashboard query"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		data, err := s.Stats.Dashboard(ctx, time.Unix(from, 0), time.Unix(to, 0), before, limit)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, data)
	})
	mux.HandleFunc("GET /v1/dashboard/detections", func(w http.ResponseWriter, r *http.Request) {
		from, err1 := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
		to, err2 := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
		before, err3 := strconv.ParseInt(defaultValue(r.URL.Query().Get("before"), "0"), 10, 64)
		limit, err4 := strconv.Atoi(defaultValue(r.URL.Query().Get("limit"), "100"))
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid detection page query"))
			return
		}
		if from < 0 || to <= from || before < 0 || limit < 1 || limit > 1000 {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid detection page range, cursor, or limit"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		page, err := s.Stats.DetectionPage(ctx, time.Unix(from, 0), time.Unix(to, 0), before, limit)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, err)
			return
		}
		writeJSON(w, http.StatusOK, page)
	})
	mux.HandleFunc("POST /v1/blocks/reconcile", func(w http.ResponseWriter, r *http.Request) {
		if s.Reconcile == nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("firewall reconciliation unavailable"))
			return
		}
		if r.ContentLength > 0 {
			writeError(w, http.StatusBadRequest, fmt.Errorf("request body must be empty"))
			return
		}
		if err := s.Reconcile(r.Context()); err != nil {
			writeError(w, http.StatusServiceUnavailable, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "reconciled"})
	})
	mux.HandleFunc("POST /v1/blocks/unblock", func(w http.ResponseWriter, r *http.Request) {
		if s.Unblock == nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("unblock unavailable"))
			return
		}
		var input struct {
			IP string `json:"ip"`
		}
		if err := decodeBody(w, r, &input); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		ip, err := netip.ParseAddr(input.IP)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid IP address"))
			return
		}
		result := s.Unblock(r.Context(), ip.Unmap())
		if result.Status != action.StatusRemoved && result.Status != action.StatusAlreadyAbsent && result.Status != action.StatusWouldRemove {
			writeError(w, http.StatusServiceUnavailable, result.Err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": string(result.Status), "ip": ip.Unmap().String(), "reason": result.Reason})
	})
	mux.HandleFunc("POST /v1/blocks", func(w http.ResponseWriter, r *http.Request) {
		if s.ManualBlock == nil {
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf("manual blocking unavailable"))
			return
		}
		var input struct {
			IP        string    `json:"ip"`
			RuleID    string    `json:"rule_id"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		if err := decodeBody(w, r, &input); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		ip, err := netip.ParseAddr(input.IP)
		if err != nil || input.RuleID == "" || input.ExpiresAt.IsZero() {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid manual block request"))
			return
		}
		result := s.ManualBlock(r.Context(), ip.Unmap(), input.RuleID, input.ExpiresAt)
		if result.Status != action.StatusApplied && result.Status != action.StatusAlreadyActive {
			err := result.Err
			if err == nil {
				err = fmt.Errorf("selected rule has no active firewall backend")
			}
			writeError(w, http.StatusServiceUnavailable, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": string(result.Status), "ip": ip.Unmap().String(), "rule_id": input.RuleID, "expires_at": input.ExpiresAt})
	})
	return mux
}

func decodeYAMLDocumentBody(w http.ResponseWriter, r *http.Request, target *configservice.YAMLDocumentUpdate) error {
	if r.Header.Get("Content-Type") != "application/json" {
		return fmt.Errorf("Content-Type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, (2<<20)+4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid YAML document request")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("one JSON object required")
	}
	return nil
}

func Serve(ctx context.Context, path string, service *Service) error {
	listener, err := listen(path)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close(); _ = os.Remove(path) }()
	server := &http.Server{Handler: service.handler(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	if service.Ready != nil {
		close(service.Ready)
	}
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		err := <-done
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func listen(path string) (net.Listener, error) {
	if path == "" {
		return nil, fmt.Errorf("web socket path is empty")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to replace non-socket web path %q", path)
		}
		conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("web socket %q is already active", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		_ = listener.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return listener, nil
}

type Client struct {
	path   string
	client *http.Client
}

func NewClient(path string) *Client {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", path)
	}}
	return &Client{path: path, client: &http.Client{Transport: transport, Timeout: 8 * time.Second}}
}

type RemoteError struct {
	Status  int
	Message string
}

func (e *RemoteError) Error() string { return e.Message }

func (c *Client) request(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://logban"+path, body)
	if err != nil {
		return err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("contact logban daemon through %s: %w", c.path, err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&failure)
		if failure.Error == "" {
			failure.Error = res.Status
		}
		return &RemoteError{Status: res.StatusCode, Message: failure.Error}
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(output)
}

func (c *Client) Dashboard(ctx context.Context, from, to time.Time, before int64, limit int) (storage.Dashboard, error) {
	path := fmt.Sprintf("/v1/dashboard?from=%d&to=%d&before=%d&limit=%d", from.Unix(), to.Unix(), before, limit)
	var result storage.Dashboard
	err := c.request(ctx, http.MethodGet, path, nil, &result)
	return result, err
}

func (c *Client) DetectionPage(ctx context.Context, from, to time.Time, before int64, limit int) (storage.DetectionPage, error) {
	path := fmt.Sprintf("/v1/dashboard/detections?from=%d&to=%d&before=%d&limit=%d", from.Unix(), to.Unix(), before, limit)
	var result storage.DetectionPage
	err := c.request(ctx, http.MethodGet, path, nil, &result)
	return result, err
}

func (c *Client) Config(ctx context.Context) (ConfigState, error) {
	var result ConfigState
	err := c.request(ctx, http.MethodGet, "/v1/config", nil, &result)
	return result, err
}

func (c *Client) ConfigPreview(ctx context.Context) (configservice.YAMLPreview, error) {
	var result configservice.YAMLPreview
	err := c.request(ctx, http.MethodGet, "/v1/config/preview", nil, &result)
	return result, err
}

func (c *Client) ReadYAMLDocument(ctx context.Context) (configservice.YAMLDocument, error) {
	var result configservice.YAMLDocument
	err := c.request(ctx, http.MethodGet, "/v1/config/yaml", nil, &result)
	return result, err
}

func (c *Client) SaveYAMLDocument(ctx context.Context, update configservice.YAMLDocumentUpdate) (configservice.YAMLPreview, error) {
	var result configservice.YAMLPreview
	err := c.request(ctx, http.MethodPut, "/v1/config/yaml", update, &result)
	return result, err
}

func (c *Client) SaveYAML09Rule(ctx context.Context, ruleID string, update configservice.YAML09RuleUpdate) (configservice.YAMLPreview, error) {
	var result configservice.YAMLPreview
	err := c.request(ctx, http.MethodPut, "/v1/config/rules/"+url.PathEscape(ruleID), update, &result)
	return result, err
}

func (c *Client) ChallengeStatus(ctx context.Context) (challengeadmin.Status, error) {
	var result challengeadmin.Status
	err := c.request(ctx, http.MethodGet, "/v1/challenge/status", nil, &result)
	return result, err
}

func (c *Client) SoftBlocks(ctx context.Context, limit int) ([]storage.SoftBlockLease, error) {
	var result []storage.SoftBlockLease
	err := c.request(ctx, http.MethodGet, fmt.Sprintf("/v1/soft-blocks?limit=%d", limit), nil, &result)
	return result, err
}

func (c *Client) ChallengeMetrics(ctx context.Context, from, to time.Time, limit int) ([]challengeadmin.Metric, error) {
	path := fmt.Sprintf("/v1/challenge/metrics?from=%d&to=%d&limit=%d", from.Unix(), to.Unix(), limit)
	var result []challengeadmin.Metric
	err := c.request(ctx, http.MethodGet, path, nil, &result)
	return result, err
}

func (c *Client) SaveRules(ctx context.Context, update configservice.Update) (ConfigState, error) {
	var result ConfigState
	err := c.request(ctx, http.MethodPut, "/v1/config/rules", update, &result)
	return result, err
}
func (c *Client) ReconcileBlocks(ctx context.Context) error {
	var result map[string]string
	return c.request(ctx, http.MethodPost, "/v1/blocks/reconcile", nil, &result)
}
func (c *Client) Unblock(ctx context.Context, ip netip.Addr) error {
	var result struct{ Status, IP, Reason string }
	return c.request(ctx, http.MethodPost, "/v1/blocks/unblock", map[string]string{"ip": ip.Unmap().String()}, &result)
}

func (c *Client) ManualBlock(ctx context.Context, ip netip.Addr, ruleID string, expiresAt time.Time) error {
	var result map[string]any
	return c.request(ctx, http.MethodPost, "/v1/blocks", map[string]any{"ip": ip.Unmap().String(), "rule_id": ruleID, "expires_at": expiresAt}, &result)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func decodeBody(w http.ResponseWriter, r *http.Request, target any) error {
	if r.Header.Get("Content-Type") != "application/json" {
		return fmt.Errorf("Content-Type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid JSON body")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("one JSON object required")
	}
	return nil
}

func defaultValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
