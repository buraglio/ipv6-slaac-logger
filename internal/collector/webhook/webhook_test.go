package webhook_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buraglio/ipv6-slaac-logger/internal/collector/config"
	"github.com/buraglio/ipv6-slaac-logger/internal/collector/webhook"
	"github.com/buraglio/ipv6-slaac-logger/internal/event"
)

func cfg(url string, events []string) config.WebhookConfig {
	return config.WebhookConfig{
		URL: url, Events: events,
		Token: "tok", RetryMax: 1, QueueDepth: 10, Timeout: "1s",
	}
}

func regAdd() event.Event {
	e := event.New(event.RegAdd, time.Now())
	e.Addr = "2001:db8::1"
	return e
}

func TestDispatcherDelivers(t *testing.T) {
	var received atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e event.Event
		if err := json.NewDecoder(r.Body).Decode(&e); err == nil && e.Type == event.RegAdd {
			received.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := webhook.NewDispatcher(cfg(srv.URL, []string{event.RegAdd}), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go d.Run(ctx)

	d.Enqueue(regAdd())

	deadline := time.Now().Add(2 * time.Second)
	for received.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if received.Load() != 1 {
		t.Fatalf("want 1 delivery, got %d", received.Load())
	}
}

func TestDispatcherFiltersEvents(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := webhook.NewDispatcher(cfg(srv.URL, []string{event.RegAdd}), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	go d.Run(ctx)

	nd := event.New(event.NDNew, time.Now())
	d.Enqueue(nd) // should be filtered out

	<-ctx.Done()
	if hits.Load() != 0 {
		t.Fatalf("want 0 deliveries for nd.new, got %d", hits.Load())
	}
}

func TestDispatcherDropsOnFull(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block // block delivery so the channel fills
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(block)

	c := config.WebhookConfig{URL: srv.URL, Events: []string{event.RegAdd},
		Token: "tok", RetryMax: 0, QueueDepth: 1, Timeout: "5s"}
	d := webhook.NewDispatcher(c, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)

	// First event occupies the dispatcher goroutine; second fills the channel;
	// third should be dropped non-blocking.
	d.Enqueue(regAdd())
	time.Sleep(20 * time.Millisecond) // let dispatcher pick up first event
	d.Enqueue(regAdd())               // fills channel
	if ok := d.Enqueue(regAdd()); ok {
		t.Fatal("third enqueue should return false (channel full)")
	}
}

func TestDispatcherRetriesOnFailure(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	c := config.WebhookConfig{URL: srv.URL, Events: []string{event.RegAdd},
		Token: "tok", RetryMax: 3, QueueDepth: 10, Timeout: "1s"}
	d := webhook.NewDispatcher(c, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.Run(ctx)

	d.Enqueue(regAdd())

	deadline := time.Now().Add(5 * time.Second)
	for attempts.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if attempts.Load() < 3 {
		t.Fatalf("want ≥3 attempts, got %d", attempts.Load())
	}
}

func TestDispatcherShutdownDoesNotBlock(t *testing.T) {
	// Target always returns 500 → triggers retry sleep
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	// Short HTTP timeout, long retry backoff: without ctx fix, shutdown would
	// block for RetryMax * growing backoff seconds during drain.
	c := config.WebhookConfig{URL: srv.URL, Events: []string{event.RegAdd},
		Token: "tok", RetryMax: 5, QueueDepth: 10, Timeout: "50ms"}
	d := webhook.NewDispatcher(c, nil)
	ctx, cancel := context.WithCancel(context.Background())

	// Fill the queue before starting Run so events are ready to drain.
	for i := 0; i < 5; i++ {
		d.Enqueue(regAdd())
	}

	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()

	time.Sleep(60 * time.Millisecond) // let dispatcher start processing one event
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run blocked on retry sleep after ctx cancel (should return within 2s)")
	}
}
