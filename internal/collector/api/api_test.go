package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buraglio/ipv6-slaac-logger/internal/collector/api"
	"github.com/buraglio/ipv6-slaac-logger/internal/collector/store"
	"github.com/buraglio/ipv6-slaac-logger/internal/event"
)

const testToken = "testtoken"

func newServer(t *testing.T) (*api.Server, *store.Store) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "api.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := &api.Server{
		DBPath: dbPath,
		Token:  testToken,
		Start:  time.Now(),
		Stats:  func() map[string]uint64 { return map[string]uint64{"received": 1} },
		Log:    slog.Default(),
	}
	return srv, st
}

func get(t *testing.T, srv *api.Server, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	srv.ServeHTTP(w, r)
	return w
}

func TestAPIAuthRequired(t *testing.T) {
	srv, _ := newServer(t)
	if w := get(t, srv, "/v1/bindings", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no token: status = %d", w.Code)
	}
	if w := get(t, srv, "/v1/bindings", "wrong"); w.Code != http.StatusUnauthorized {
		t.Errorf("bad token: status = %d", w.Code)
	}
	if w := get(t, srv, "/v1/bindings", testToken); w.Code != http.StatusOK {
		t.Errorf("good token: status = %d", w.Code)
	}
}

func TestAPIBindingsAll(t *testing.T) {
	srv, st := newServer(t)
	t0 := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	b1 := store.Binding{Addr: netip.MustParseAddr("2001:db8::1"), DUID: "00:03:00:01:aa:bb:cc:dd:ee:ff",
		Link: "eth0", FirstSeen: t0, LastSeen: t0, ExpiresAt: t0.Add(24 * time.Hour)}
	b2 := store.Binding{Addr: netip.MustParseAddr("2001:db8::2"), DUID: "00:03:00:01:aa:bb:cc:dd:ee:00",
		Link: "eth0", FirstSeen: t0, LastSeen: t0, ExpiresAt: t0.Add(24 * time.Hour)}
	if err := st.Commit(context.Background(), store.Change{Put: []store.Binding{b1, b2}}); err != nil {
		t.Fatal(err)
	}
	w := get(t, srv, "/v1/bindings", testToken)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var got []store.Binding
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 2 {
		t.Fatalf("want 2 bindings, got %d: %v", len(got), err)
	}
}

func TestAPISightingsAll(t *testing.T) {
	srv, st := newServer(t)
	t0 := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	sg := store.Sighting{MAC: "aa:bb:cc:dd:ee:ff", Addr: netip.MustParseAddr("2001:db8::1"),
		Link: "eth0", Kind: "na", FirstSeen: t0, LastSeen: t0}
	if err := st.Commit(context.Background(), store.Change{PutSightings: []store.Sighting{sg}}); err != nil {
		t.Fatal(err)
	}
	w := get(t, srv, "/v1/sightings", testToken)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var got []store.Sighting
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 {
		t.Fatalf("want 1 sighting, got %d: %v", len(got), err)
	}
}

func TestAPIEventsNoFilter(t *testing.T) {
	srv, st := newServer(t)
	t0 := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		e := event.New(event.NDNew, t0.Add(time.Duration(i)*time.Minute))
		e.Addr = "2001:db8::1"
		if err := st.Commit(context.Background(), store.Change{Events: []event.Event{e}}); err != nil {
			t.Fatal(err)
		}
	}
	// No filter → returns up to 100 (all 5 here).
	w := get(t, srv, "/v1/events", testToken)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var got []event.Event
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 5 {
		t.Fatalf("want 5 events, got %d: %v", len(got), err)
	}
	// limit=2
	w = get(t, srv, "/v1/events?limit=2", testToken)
	json.Unmarshal(w.Body.Bytes(), &got)
	if len(got) != 2 {
		t.Fatalf("limit=2: want 2, got %d", len(got))
	}
	// limit=0 and limit=1001 → 400
	for _, q := range []string{"/v1/events?limit=0", "/v1/events?limit=1001"} {
		if w := get(t, srv, q, testToken); w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", q, w.Code)
		}
	}
}

func TestAPIEventsWithFilter(t *testing.T) {
	srv, st := newServer(t)
	t0 := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	addr1, addr2 := "2001:db8::1", "2001:db8::2"
	for _, a := range []string{addr1, addr2} {
		e := event.New(event.NDNew, t0)
		e.Addr = a
		if err := st.Commit(context.Background(), store.Change{Events: []event.Event{e}}); err != nil {
			t.Fatal(err)
		}
	}
	w := get(t, srv, "/v1/events?addr=2001:db8::1", testToken)
	var got []event.Event
	json.Unmarshal(w.Body.Bytes(), &got)
	if len(got) != 1 || got[0].Addr != addr1 {
		t.Fatalf("filter by addr: got %+v", got)
	}
	// Bad address → 400.
	if w := get(t, srv, "/v1/events?addr=not-an-address", testToken); w.Code != http.StatusBadRequest {
		t.Errorf("bad addr: want 400, got %d", w.Code)
	}
}

func TestAPIStatus(t *testing.T) {
	srv, _ := newServer(t)
	w := get(t, srv, "/v1/status", testToken)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["uptime_seconds"]; !ok {
		t.Error("missing uptime_seconds")
	}
	if _, ok := got["counters"]; !ok {
		t.Error("missing counters")
	}
}

func TestAPIWarnNonLoopbackNoTLS(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	srv := &api.Server{Token: testToken, Start: time.Now(), Log: log}

	// Bind to 0.0.0.0:0 with no TLS — should warn and start normally.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Skip("cannot listen on 0.0.0.0:", err)
	}
	ln.Close()

	srv.Addr = "0.0.0.0:0"
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_ = srv.Run(ctx) // returns after ctx cancelled
	if !strings.Contains(buf.String(), "non-loopback") {
		t.Errorf("expected non-loopback warning, got: %s", buf.String())
	}
}
