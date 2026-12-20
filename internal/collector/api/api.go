// Package api serves an authenticated HTTP REST query API for the collector store.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/buraglio/ipv6-slaac-logger/internal/collector/store"
)

// Server is the REST query API server.
type Server struct {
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
	switch {
	case r.URL.Path == "/v1/bindings":
		s.handleBindings(w, r)
	case r.URL.Path == "/v1/sightings":
		s.handleSightings(w, r)
	case r.URL.Path == "/v1/events":
		s.handleEvents(w, r)
	case r.URL.Path == "/v1/hosts":
		s.handleHosts(w, r)
	case r.URL.Path == "/v1/status":
		s.handleStatus(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if auth == "Bearer "+s.Token {
		return true
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

func (s *Server) openStore() (*store.Store, error) {
	return store.OpenReadOnly(s.DBPath)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (s *Server) handleBindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	addr, mac, duid := q.Get("addr"), q.Get("mac"), q.Get("duid")

	st, err := s.openStore()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}
	defer st.Close()

	ctx := r.Context()
	if addr == "" && mac == "" && duid == "" {
		bs, err := st.AllBindings(ctx)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, bs)
		return
	}
	field, value, ok := lookupParam(w, addr, mac, duid)
	if !ok {
		return
	}
	bs, err := st.BindingsWhere(ctx, field, value)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, bs)
}

func (s *Server) handleSightings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	addr, mac := q.Get("addr"), q.Get("mac")

	st, err := s.openStore()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}
	defer st.Close()

	ctx := r.Context()
	if addr == "" && mac == "" {
		sgs, err := st.Sightings(ctx, false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, sgs)
		return
	}
	field, value, ok := lookupParam(w, addr, mac, "")
	if !ok {
		return
	}
	sgs, err := st.SightingsWhere(ctx, field, value)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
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

	st, err := s.openStore()
	if err != nil {
		http.Error(w, "store unavailable", http.StatusInternalServerError)
		return
	}
	defer st.Close()

	ctx := r.Context()

	// No field filter: return most recent N events.
	if addr == "" && mac == "" && duid == "" {
		evs, err := st.RecentEvents(ctx, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]any, len(evs))
		for i, se := range evs {
			out[i] = se.Event
		}
		writeJSON(w, out)
		return
	}

	field, value, ok := lookupParam(w, addr, mac, duid)
	if !ok {
		return
	}
	from, to, ok := parseTimeRange(w, fromS, toS)
	if !ok {
		return
	}
	evs, err := st.EventsWhere(ctx, field, value, from, to)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]any, len(evs))
	for i, se := range evs {
		out[i] = se.Event
	}
	writeJSON(w, out)
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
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
	defer st.Close()
	hosts, err := st.HostsWhere(r.Context(), field, value)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, hosts)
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
	switch {
	case addr != "":
		a, err := netip.ParseAddr(addr)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid addr: %v", err), http.StatusBadRequest)
			return "", "", false
		}
		return "addr", a.String(), true
	case mac != "":
		return "mac", mac, true
	case duid != "":
		return "duid", duid, true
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
	if host, _, err := net.SplitHostPort(s.Addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() && s.TLSCert == "" {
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
		if s.TLSCert != "" {
			mux <- hs.ListenAndServeTLS(s.TLSCert, s.TLSKey)
		} else {
			mux <- hs.ListenAndServe()
		}
	}()
	select {
	case <-ctx.Done():
		return hs.Shutdown(context.Background())
	case err := <-mux:
		if strings.Contains(err.Error(), "Server closed") {
			return nil
		}
		return err
	}
}
