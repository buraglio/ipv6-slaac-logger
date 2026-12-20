package metrics_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/buraglio/ipv6-slaac-logger/internal/collector/metrics"
)

type fakeCounter struct{ bindings, sightings int64 }

func (f fakeCounter) ActiveBindingCount(_ context.Context) (int64, error) { return f.bindings, nil }
func (f fakeCounter) LiveSightingCount(_ context.Context) (int64, error)  { return f.sightings, nil }

func TestMetricsEndpointCounters(t *testing.T) {
	stats := func() map[string]uint64 {
		return map[string]uint64{"nd_sightings": 7, "received": 3}
	}
	srv := &metrics.Server{Stats: stats, Store: fakeCounter{}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	srv.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "slaac_logger_nd_sightings_total 7") {
		t.Errorf("missing nd_sightings in:\n%s", body)
	}
	if !strings.Contains(body, "slaac_logger_received_total 3") {
		t.Errorf("missing received in:\n%s", body)
	}
	ct := w.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestMetricsEndpointGauges(t *testing.T) {
	srv := &metrics.Server{
		Stats: func() map[string]uint64 { return nil },
		Store: fakeCounter{bindings: 2, sightings: 5},
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	if !strings.Contains(body, "slaac_logger_active_bindings 2") {
		t.Errorf("missing active_bindings in:\n%s", body)
	}
	if !strings.Contains(body, "slaac_logger_live_sightings 5") {
		t.Errorf("missing live_sightings in:\n%s", body)
	}
}
