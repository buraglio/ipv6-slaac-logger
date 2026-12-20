// Package webhook delivers collector events to outbound HTTP endpoints.
package webhook

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/buraglio/ipv6-slaac-logger/internal/collector/config"
	"github.com/buraglio/ipv6-slaac-logger/internal/event"
)

// Dispatcher delivers matching events to one webhook URL.
type Dispatcher struct {
	cfg config.WebhookConfig
	ch  chan event.Event
	log *slog.Logger
}

// NewDispatcher creates a Dispatcher for cfg. log may be nil.
func NewDispatcher(cfg config.WebhookConfig, log *slog.Logger) *Dispatcher {
	return &Dispatcher{cfg: cfg, ch: make(chan event.Event, cfg.QueueDepth), log: log}
}

// Chan returns the channel that the Recorder should send events to.
func (d *Dispatcher) Chan() chan<- event.Event { return d.ch }

// Enqueue sends e to the dispatcher's channel non-blocking.
// Returns false if the channel is full (event dropped).
func (d *Dispatcher) Enqueue(e event.Event) bool {
	select {
	case d.ch <- e:
		return true
	default:
		if d.log != nil {
			d.log.Warn("webhook: queue full, dropping event", "url", d.cfg.URL, "event", e.Type)
		}
		return false
	}
}

// Run drains the channel and delivers events until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	client := &http.Client{Timeout: d.cfg.TimeoutDuration()}
	for {
		select {
		case <-ctx.Done():
			// Drain remaining events, respecting ctx so retry sleeps abort.
			for len(d.ch) > 0 {
				e := <-d.ch
				d.deliver(ctx, client, e)
			}
			return
		case e := <-d.ch:
			d.deliver(ctx, client, e)
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, client *http.Client, e event.Event) {
	if !slices.Contains(d.cfg.Events, e.Type) {
		return
	}
	body, err := e.JSON()
	if err != nil {
		return
	}
	backoff := time.Second
	for attempt := 0; attempt <= d.cfg.RetryMax; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			backoff *= 2
		}
		req, err := http.NewRequest(http.MethodPost, d.cfg.URL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", d.cfg.EffectiveAuthHeader()+" "+d.cfg.Token)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return // success or permanent client error
			}
		}
		if d.log != nil {
			d.log.Warn("webhook: delivery failed", "url", d.cfg.URL, "attempt", attempt+1)
		}
	}
}
