package health

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadyRequiresListenerAndTailnet(t *testing.T) {
	state := &State{Tailnet: func(context.Context) (bool, string) { return true, "tsdnsproxy" }}
	if state.Live() == false || state.Ready(context.Background()) {
		t.Fatalf("startup live=%v ready=%v", state.Live(), state.Ready(context.Background()))
	}
	state.AddListener()
	if !state.Ready(context.Background()) {
		t.Fatal("expected ready")
	}
	state.Tailnet = func(context.Context) (bool, string) { return false, "" }
	if state.Ready(context.Background()) || !state.Live() {
		t.Fatal("tailnet down should clear readiness only")
	}
	state.Fail()
	if state.Live() {
		t.Fatal("failed state should not be live")
	}
}

func TestHealthGrantFields(t *testing.T) {
	state := &State{Grants: func() GrantStatus {
		return GrantStatus{CapName: "example.com/cap/dns", Checked: true, Granted: false, GrantRules: 0, FileRules: 2}
	}}
	srv := &Server{state: state}
	rr := httptest.NewRecorder()
	srv.health(rr, httptest.NewRequest(http.MethodGet, "/health", nil))
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if got := string(raw["cap"]); got != `{"name":"example.com/cap/dns","checked":true,"granted":false}` {
		t.Fatalf("cap = %s", got)
	}
	if got := string(raw["rules"]); got != `{"grant":0,"file":2}` {
		t.Fatalf("rules = %s", got)
	}
}

func TestHTTPHandlers(t *testing.T) {
	state := &State{Tailnet: func(context.Context) (bool, string) { return true, "dns" }}
	state.AddListener()
	srv := &Server{state: state}
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rr := httptest.NewRecorder()
	srv.health(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("health status %d", rr.Code)
	}
	var body statusBody
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Ready || body.Listeners != 1 || !body.Tailscale.Connected || body.Tailscale.Hostname != "dns" {
		t.Fatalf("%+v", body)
	}
	if body.Cap != nil || body.Rules != nil {
		t.Fatalf("cap fields without Grants: %+v", body)
	}

	rr = httptest.NewRecorder()
	srv.ready(rr, httptest.NewRequest(http.MethodGet, "/ready", nil))
	got, _ := io.ReadAll(rr.Body)
	if rr.Code != http.StatusOK || string(got) != "ready\n" {
		t.Fatalf("ready %d %q", rr.Code, got)
	}

	state.ShuttingDown()
	rr = httptest.NewRecorder()
	srv.health(rr, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("shutdown health %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	srv.ready(rr, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("shutdown ready %d", rr.Code)
	}
}

func TestHealthRuleErrors(t *testing.T) {
	state := &State{Grants: func() GrantStatus {
		return GrantStatus{CapName: "example.com/cap/dns", GrantRules: 3, FileRules: 2,
			FileError: "rules file /etc/tsdnsproxy/rules.json: bad", GrantErrorPeers: 1, GrantError: "grant 0 rule example.internal: bad"}
	}}
	srv := &Server{state: state}
	rr := httptest.NewRecorder()
	srv.health(rr, httptest.NewRequest(http.MethodGet, "/health", nil))
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	want := `{"grant":3,"file":2,"file_error":"rules file /etc/tsdnsproxy/rules.json: bad","grant_error":"grant 0 rule example.internal: bad","grant_error_peers":1}`
	if got := string(raw["rules"]); got != want {
		t.Fatalf("rules = %s", got)
	}
}

func TestFallbackServesOtherPaths(t *testing.T) {
	srv := &Server{state: &State{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", srv.health)
	mux.HandleFunc("/", srv.serveFallback)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("before SetFallback: %d", rr.Code)
	}
	srv.SetFallback(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ui " + r.URL.Path))
	}))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if rr.Body.String() != "ui /api/config" {
		t.Fatalf("fallback body %q", rr.Body.String())
	}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/health", nil))
	if !strings.Contains(rr.Body.String(), `"status"`) {
		t.Fatalf("/health was replaced: %q", rr.Body.String())
	}
}
