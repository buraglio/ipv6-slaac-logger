// Package metrics serves a hand-rolled Prometheus text exposition at /metrics.
package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// LiveCounter provides live database gauges for the metrics endpoint.
type LiveCounter interface {
	ActiveBindingCount(ctx context.Context) (int64, error)
	LiveSightingCount(ctx context.Context) (int64, error)
}

// Server serves Prometheus text metrics at /metrics.
type Server struct {
	Addr  string
	Stats func() map[string]uint64
	Store LiveCounter
	Log   *slog.Logger
}

// ServeHTTP writes Prometheus text format for all counters and the two gauges.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var sb strings.Builder

	// Counters from Stats closure.
	if s.Stats != nil {
		counters := s.Stats()
		keys := make([]string, 0, len(counters))
		for k := range counters {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := "slaac_logger_" + k + "_total"
			fmt.Fprintf(&sb, "# TYPE %s counter\n%s %d\n", name, name, counters[k])
		}
	}

	// Gauges from store.
	if s.Store != nil {
		if n, err := s.Store.ActiveBindingCount(ctx); err == nil {
			fmt.Fprintf(&sb, "# TYPE slaac_logger_active_bindings gauge\nslaac_logger_active_bindings %d\n", n)
		}
		if n, err := s.Store.LiveSightingCount(ctx); err == nil {
			fmt.Fprintf(&sb, "# TYPE slaac_logger_live_sightings gauge\nslaac_logger_live_sightings %d\n", n)
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprint(w, sb.String())
}

// Run starts the HTTP server and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	// Warn if bound to non-loopback.
	if host, _, err := net.SplitHostPort(s.Addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
			if s.Log != nil {
				s.Log.Warn("metrics endpoint bound to non-loopback address", "addr", s.Addr)
			}
		}
	}
	hs := &http.Server{Addr: s.Addr, Handler: s, ReadHeaderTimeout: 5 * time.Second}
	ch := make(chan error, 1)
	go func() { ch <- hs.ListenAndServe() }()
	select {
	case <-ctx.Done():
		return hs.Shutdown(context.Background())
	case err := <-ch:
		return err
	}
}
