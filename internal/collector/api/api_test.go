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
	"sync"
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
	t.Cleanup(func() { srv.Close() })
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

func TestEventPaginationAndTimeFilters(t *testing.T) {
	srv, st := newServer(t)
	t0 := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		e := event.New(event.NDNew, t0.Add(time.Duration(i)*time.Minute))
		e.Addr = "2001:db8::1"
		if err := st.Commit(context.Background(), store.Change{Events: []event.Event{e}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, filter := range []string{"", "&addr=2001:db8::1"} {
		path := "/v1/events?limit=1&from=2026-11-08T12:01:00Z&to=2026-11-08T12:02:00Z" + filter
		w := get(t, srv, path, testToken)
		var first []event.Event
		if err := json.Unmarshal(w.Body.Bytes(), &first); err != nil || len(first) != 1 || !first[0].TS.Equal(t0.Add(2*time.Minute)) {
			t.Fatalf("first page: %s %v", w.Body.String(), err)
		}
		cursor := w.Header().Get("X-Next-Cursor")
		if cursor == "" {
			t.Fatal("missing cursor")
		}
		w = get(t, srv, path+"&before="+cursor, testToken)
		var second []event.Event
		if err := json.Unmarshal(w.Body.Bytes(), &second); err != nil || len(second) != 1 || !second[0].TS.Equal(t0.Add(time.Minute)) {
			t.Fatalf("second page: %s %v", w.Body.String(), err)
		}
	}
	for _, path := range []string{"/v1/events?from=bad", "/v1/events?before=0", "/v1/events?from=2026-11-09T00:00:00Z&to=2026-11-08T00:00:00Z", "/v1/events?addr=::1&mac=aa"} {
		if w := get(t, srv, path, testToken); w.Code != 400 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestIPv6Listeners(t *testing.T) {
	for _, host := range []string{"::1", "::"} {
		t.Run(host, func(t *testing.T) {
			ln, err := net.Listen("tcp6", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Skipf("IPv6 unavailable: %v", err)
			}
			addr := ln.Addr().String()
			ln.Close()
			srv, _ := newServer(t)
			srv.Addr = addr
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- srv.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("server: %v", err)
				}
			}()
			_, port, _ := net.SplitHostPort(addr)
			client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second}
			deadline := time.Now().Add(2 * time.Second)
			for {
				req, _ := http.NewRequest("GET", "http://"+net.JoinHostPort("::1", port)+"/v1/status", nil)
				req.Header.Set("Authorization", "Bearer "+testToken)
				resp, err := client.Do(req)
				if err == nil {
					resp.Body.Close()
					if resp.StatusCode != 200 {
						t.Fatalf("status %d", resp.StatusCode)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("IPv6 request: %v", err)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestCollectionPagination(t *testing.T) {
	srv, st := newServer(t)
	now := time.Now()
	for _, addr := range []string{"2001:db8::1", "2001:db8::2"} {
		if err := st.Commit(context.Background(), store.Change{Put: []store.Binding{{Addr: netip.MustParseAddr(addr), DUID: "00:03", FirstSeen: now, LastSeen: now, ExpiresAt: now.Add(time.Hour)}}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/v1/bindings?limit=1&offset=1", "/v1/bindings?duid=0003&limit=1&offset=1"} {
		w := get(t, srv, path, testToken)
		var got []store.Binding
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 || got[0].Addr.String() != "2001:db8::2" {
			t.Fatalf("%s: %s (%v)", path, w.Body.String(), err)
		}
	}
	for _, path := range []string{"/v1/bindings?limit=0", "/v1/sightings?offset=-1", "/v1/hosts?addr=::1&limit=1001"} {
		if w := get(t, srv, path, testToken); w.Code != 400 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestIdentityNormalizationAndValidation(t *testing.T) {
	srv, st := newServer(t)
	now := time.Now().UTC()
	b := store.Binding{Addr: netip.MustParseAddr("2001:db8::1"), DUID: "00:03:00:01:aa:bb:cc:dd:ee:ff", MAC: "aa:bb:cc:dd:ee:ff", FirstSeen: now, LastSeen: now, ExpiresAt: now.Add(time.Hour)}
	if err := st.Commit(context.Background(), store.Change{Put: []store.Binding{b}}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/bindings?mac=AA-BB-CC-DD-EE-FF", "/v1/bindings?duid=00030001AABBCCDDEEFF", "/v1/bindings?duid=00:03:00:01:AA:BB:CC:DD:EE:FF"} {
		w := get(t, srv, path, testToken)
		var got []store.Binding
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 {
			t.Errorf("%s: %s (%v)", path, w.Body.String(), err)
		}
	}
	for _, path := range []string{"/v1/bindings?mac=bogus", "/v1/bindings?mac=aa:bb:cc:dd:ee:ff:00:11", "/v1/bindings?duid=0:003", "/v1/bindings?duid=00", "/v1/bindings?duid=xyz"} {
		if w := get(t, srv, path, testToken); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestRouterAPI(t *testing.T) {
	srv, st := newServer(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := store.Router{Link: "eth0", MAC: "aa:bb:cc:dd:ee:ff", Addr: netip.MustParseAddr("fe80::1"), FirstSeen: now, LastSeen: now}
	if err := st.Commit(context.Background(), store.Change{PutRouters: []store.Router{r}}); err != nil {
		t.Fatal(err)
	}
	w := get(t, srv, "/v1/routers?limit=1&since=2026-01-01T00:00:00Z", testToken)
	var got []store.Router
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 || got[0].Addr != r.Addr {
		t.Fatalf("routers: %s (%v)", w.Body.String(), err)
	}
	if w := get(t, srv, "/v1/routers?since=bad", testToken); w.Code != 400 {
		t.Fatal(w.Code)
	}
}

func TestPoolConcurrentRequestsAndClose(t *testing.T) {
	srv, _ := newServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/v1/bindings", nil)
			req.Header.Set("Authorization", "Bearer "+testToken)
			srv.ServeHTTP(w, req)
			if w.Code != 200 {
				t.Errorf("status %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if w := get(t, srv, "/v1/bindings", testToken); w.Code != 500 {
		t.Fatalf("after close: %d", w.Code)
	}
}
