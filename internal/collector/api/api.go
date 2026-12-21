// Package api serves an authenticated HTTP REST query API for the collector store.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/buraglio/ipv6-slaac-logger/internal/collector/store"
	"github.com/buraglio/ipv6-slaac-logger/internal/dhcp6"
)

// Server is the REST query API server.
type Server struct {
	mu      sync.Mutex
	db      *store.Store
	closed  bool
	Addr    string
	DBPath  string
	Token   string
	TLSCert string
	TLSKey  string
	Start   time.Time
	Stats   func() map[string]uint64
	Log     *slog.Logger
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch {
	case r.URL.Path == "/v1/bindings":
		s.handleBindings(w, r)
	case r.URL.Path == "/v1/sightings":
		s.handleSightings(w, r)
	case r.URL.Path == "/v1/events":
		s.handleEvents(w, r)
	case r.URL.Path == "/v1/hosts":
		s.handleHosts(w, r)
	case r.URL.Path == "/v1/routers":
		s.handleRouters(w, r)
	case r.URL.Path == "/v1/status":
		s.handleStatus(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if s.Token != "" && subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+s.Token)) == 1 {
		return true
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

func (s *Server) openStore() (*store.Store, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("api: server closed")
	}
	if s.db == nil {
		var err error
		s.db, err = store.OpenReadOnly(s.DBPath)
		if err != nil {
			return nil, err
		}
	}
	return s.db, nil
}

// Close releases the API's read-only database pool. It is safe to call repeatedly.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *Server) storeError(w http.ResponseWriter, err error) {
	if s.Log != nil {
		s.Log.Error("api: query failed", "err", err)
	}
	http.Error(w, "store unavailable", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func pageParams(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	limit, offset := 100, 0
	for _, item := range []struct {
		name     string
		dest     *int
		min, max int
	}{{"limit", &limit, 1, 1000}, {"offset", &offset, 0, 1000000}} {
		if v := r.URL.Query().Get(item.name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < item.min || n > item.max {
				http.Error(w, "invalid "+item.name, http.StatusBadRequest)
				return 0, 0, false
			}
			*item.dest = n
		}
	}
	return limit, offset, true
}

func (s *Server) handleBindings(w http.ResponseWriter, r *http.Request) {
	limit, offset, valid := pageParams(w, r)
	if !valid {
		return
	}
	q := r.URL.Query()
	addr, mac, duid := q.Get("addr"), q.Get("mac"), q.Get("duid")

	st, err := s.openStore()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}

	ctx := r.Context()
	if addr == "" && mac == "" && duid == "" {
		bs, err := st.BindingPage(ctx, "", "", limit, offset)
		if err != nil {
			s.storeError(w, err)
			return
		}
		writeJSON(w, bs)
		return
	}
	field, value, ok := lookupParam(w, addr, mac, duid)
	if !ok {
		return
	}
	bs, err := st.BindingPage(ctx, field, value, limit, offset)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, bs)
}

func (s *Server) handleSightings(w http.ResponseWriter, r *http.Request) {
	limit, offset, valid := pageParams(w, r)
	if !valid {
		return
	}
	q := r.URL.Query()
	addr, mac := q.Get("addr"), q.Get("mac")

	st, err := s.openStore()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}

	ctx := r.Context()
	if addr == "" && mac == "" {
		sgs, err := st.SightingPage(ctx, "", "", limit, offset)
		if err != nil {
			s.storeError(w, err)
			return
		}
		writeJSON(w, sgs)
		return
	}
	field, value, ok := lookupParam(w, addr, mac, "")
	if !ok {
		return
	}
	sgs, err := st.SightingPage(ctx, field, value, limit, offset)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, sgs)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	addr, mac, duid := q.Get("addr"), q.Get("mac"), q.Get("duid")
	fromS, toS := q.Get("from"), q.Get("to")
	limitS := q.Get("limit")

	limit := 100
	if limitS != "" {
		n, err := strconv.Atoi(limitS)
		if err != nil || n < 1 || n > 1000 {
			http.Error(w, "limit must be 1–1000", http.StatusBadRequest)
			return
		}
		limit = n
	}

	from, to, ok := parseTimeRange(w, fromS, toS)
	if !ok {
		return
	}
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		http.Error(w, "from must not be after to", http.StatusBadRequest)
		return
	}
	var field, value string
	if addr != "" || mac != "" || duid != "" {
		field, value, ok = lookupParam(w, addr, mac, duid)
		if !ok {
			return
		}
	}
	var before int64
	if cursor := q.Get("before"); cursor != "" {
		var err error
		before, err = strconv.ParseInt(cursor, 10, 64)
		if err != nil || before < 1 {
			http.Error(w, "invalid before cursor", http.StatusBadRequest)
			return
		}
	}
	st, err := s.openStore()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}

	evs, err := st.EventPage(r.Context(), field, value, from, to, before, limit+1)
	if err != nil {
		if s.Log != nil {
			s.Log.Error("api: query events", "err", err)
		}
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}
	if len(evs) > limit {
		evs = evs[:limit]
		w.Header().Set("X-Next-Cursor", strconv.FormatInt(evs[len(evs)-1].ID, 10))
	}
	out := make([]any, len(evs))
	for i, se := range evs {
		out[i] = se.Event
	}
	writeJSON(w, out)
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	limit, offset, valid := pageParams(w, r)
	if !valid {
		return
	}
	q := r.URL.Query()
	addr, mac, duid := q.Get("addr"), q.Get("mac"), q.Get("duid")
	field, value, ok := lookupParam(w, addr, mac, duid)
	if !ok {
		return
	}
	st, err := s.openStore()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}

	hosts, err := st.HostsPage(r.Context(), field, value, limit, offset)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, hosts)
}

func (s *Server) handleRouters(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := pageParams(w, r)
	if !ok {
		return
	}
	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		var err error
		since, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Error(w, "invalid since", http.StatusBadRequest)
			return
		}
	}
	st, err := s.openStore()
	if err != nil {
		s.storeError(w, err)
		return
	}
	routers, err := st.RouterPage(r.Context(), since, limit, offset)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, routers)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"uptime_seconds": time.Since(s.Start).Seconds(),
	}
	if s.Stats != nil {
		out["counters"] = s.Stats()
	}
	writeJSON(w, out)
}

// lookupParam returns (field, value) for the first non-empty of addr/mac/duid,
// validating the value. Writes 400 and returns ok=false on invalid input.
func lookupParam(w http.ResponseWriter, addr, mac, duid string) (field, value string, ok bool) {
	count := 0
	for _, v := range []string{addr, mac, duid} {
		if v != "" {
			count++
		}
	}
	if count > 1 {
		http.Error(w, "specify only one identity filter", http.StatusBadRequest)
		return "", "", false
	}
	switch {
	case addr != "":
		a, err := netip.ParseAddr(addr)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid addr: %v", err), http.StatusBadRequest)
			return "", "", false
		}
		return "addr", a.String(), true
	case mac != "":
		m, err := net.ParseMAC(strings.TrimSpace(mac))
		if err != nil || len(m) != 6 {
			http.Error(w, "invalid MAC address", http.StatusBadRequest)
			return "", "", false
		}
		return "mac", m.String(), true
	case duid != "":
		raw := strings.TrimSpace(duid)
		if strings.Contains(raw, ":") {
			for _, part := range strings.Split(raw, ":") {
				if len(part) != 2 {
					http.Error(w, "invalid DUID", http.StatusBadRequest)
					return "", "", false
				}
			}
		}
		d, err := dhcp6.ParseHex(raw)
		if err != nil || len(d) < 2 || len(d) > 128 {
			http.Error(w, "invalid DUID", http.StatusBadRequest)
			return "", "", false
		}
		return "duid", dhcp6.FormatHex(d), true
	default:
		http.Error(w, "addr, mac, or duid required", http.StatusBadRequest)
		return "", "", false
	}
}

func parseTimeRange(w http.ResponseWriter, fromS, toS string) (from, to time.Time, ok bool) {
	var err error
	if fromS != "" {
		from, err = time.Parse(time.RFC3339, fromS)
		if err != nil {
			http.Error(w, "invalid from: "+err.Error(), http.StatusBadRequest)
			return time.Time{}, time.Time{}, false
		}
	}
	if toS != "" {
		to, err = time.Parse(time.RFC3339, toS)
		if err != nil {
			http.Error(w, "invalid to: "+err.Error(), http.StatusBadRequest)
			return time.Time{}, time.Time{}, false
		}
	}
	return from, to, true
}

// Run starts the HTTP(S) server and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	defer s.Close()
	if host, _, err := net.SplitHostPort(s.Addr); err == nil {
		if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && s.TLSCert == "" {
			if s.Log != nil {
				s.Log.Warn("api: non-loopback address without TLS; consider setting tls_cert/tls_key", "addr", s.Addr)
			}
		}
	}
	hs := &http.Server{
		Addr:              s.Addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	mux := make(chan error, 1)
	go func() {
		network := "tcp"
		if host, _, err := net.SplitHostPort(s.Addr); err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				network = "tcp6"
			}
		}
		ln, err := net.Listen(network, s.Addr)
		if err != nil {
			mux <- err
			return
		}
		if s.TLSCert != "" {
			mux <- hs.ServeTLS(ln, s.TLSCert, s.TLSKey)
		} else {
			mux <- hs.Serve(ln)
		}
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return hs.Shutdown(shutdownCtx)
	case err := <-mux:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
