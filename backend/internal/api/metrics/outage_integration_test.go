// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package metrics_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/core/dbconn"
)

// databaseProxy stands between a handle and the database, so that a test can take the database away
// from that handle alone.
type databaseProxy struct {
	listener net.Listener
	target   string

	mu    sync.Mutex
	state proxyState
	// resumed is closed when a stall ends.
	resumed chan struct{}
	conns   []net.Conn
}

type proxyState int

const (
	forwards proxyState = iota
	refuses             // every connection is closed, a new one at once
	stalls              // connections stay open and nothing passes
)

func startDatabaseProxy(t *testing.T, target string) *databaseProxy {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &databaseProxy{listener: l, target: target, resumed: make(chan struct{})}
	t.Cleanup(func() {
		_ = l.Close()
		p.set(refuses)
	})
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			go p.join(client)
		}
	}()
	return p
}

// set changes the state. Leaving a stall lets the bytes that waited pass.
func (p *databaseProxy) set(s proxyState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == stalls {
		close(p.resumed)
		p.resumed = make(chan struct{})
	}
	p.state = s
	if s == refuses {
		for _, c := range p.conns {
			_ = c.Close()
		}
		p.conns = nil
	}
}

func (p *databaseProxy) join(client net.Conn) {
	server, err := new(net.Dialer).Dial("tcp", p.target)
	if err != nil {
		_ = client.Close()
		return
	}
	p.mu.Lock()
	refused := p.state == refuses
	if !refused {
		p.conns = append(p.conns, client, server)
	}
	p.mu.Unlock()
	if refused {
		_, _ = client.Close(), server.Close()
		return
	}
	go p.copy(server, client)
	p.copy(client, server)
}

func (p *databaseProxy) copy(to, from net.Conn) {
	defer func() { _, _ = to.Close(), from.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		stalled, resumed := p.state == stalls, p.resumed
		p.mu.Unlock()
		if stalled {
			<-resumed
		}
		if _, err := to.Write(buf[:n]); err != nil {
			return
		}
	}
}

// TestCollect_SurvivesAnOutage: while the database does not answer, a scrape is still answered in time
// with everything else and without the gauges, and they come back with the database, on the same handle.
func TestCollect_SurvivesAnOutage(t *testing.T) {
	db := metricsDB(t)
	seedWork(t, db)
	dsn, err := url.Parse(metricsDatabase.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	target := dsn.Host
	// The subtests run beside each other, and this returns when both have ended, before the rows go.
	t.Run("the database", func(t *testing.T) {
		for name, outage := range map[string]proxyState{"refuses": refuses, "stalls": stalls} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				proxy := startDatabaseProxy(t, target)
				through := *dsn
				through.Host = proxy.listener.Addr().String()
				connector, err := dbconn.Connector(through.String())
				if err != nil {
					t.Fatal(err)
				}
				m := metrics.New()
				m.CollectDatabase(metrics.OpenDatabase(connector, time.Minute))
				t.Cleanup(func() { _ = m.Close() })
				m.MeasureHTTP(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(),
					httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))
				h := m.Handler()

				assertCollected(t, "before the outage", metricstest.Scrape(t, h))

				proxy.set(outage)
				waitForReuseToEnd()
				start := time.Now()
				served := metricstest.Scrape(t, h)
				if took := time.Since(start); took >= 3*time.Second {
					t.Errorf("the scrape took %s without a database, want less than 3s", took)
				}
				for _, collector := range []string{"work", "launchers"} {
					if v, ok := served.Value("stackweaver_metrics_collect_success", "collector", collector); !ok || v != 0 {
						t.Errorf("the success of %s is %v (served: %t) without a database, want 0", collector, v, ok)
					}
				}
				for _, family := range []string{"stackweaver_work", "stackweaver_work_oldest_waiting_age_seconds", "stackweaver_launchers", "stackweaver_launcher_slots_configured"} {
					if n := len(served[family].GetMetric()); n != 0 {
						t.Errorf("%s has %d series without a database, want none", family, n)
					}
				}
				if _, ok := served.Value("go_goroutines"); !ok {
					t.Error("the runtime metrics are gone with the database")
				}
				if v, _ := served.Value(requestsTotal, "method", "GET", "route", "unmatched", "code", "404"); v != 1 {
					t.Errorf("the request counter reads %v without a database, want 1", v)
				}

				proxy.set(forwards)
				waitForReuseToEnd()
				assertCollected(t, "after the outage", metricstest.Scrape(t, h))
			})
		}
	})
}

// waitForReuseToEnd waits until a scrape reads the database again.
func waitForReuseToEnd() { time.Sleep(5*time.Second + 100*time.Millisecond) }

func assertCollected(t *testing.T, when string, served metricstest.Families) {
	t.Helper()
	for _, collector := range []string{"work", "launchers"} {
		if v, _ := served.Value("stackweaver_metrics_collect_success", "collector", collector); v != 1 {
			t.Errorf("%s: the success of %s is %v, want 1", when, collector, v)
		}
	}
	if v, _ := served.Value("stackweaver_work", "kind", "ansible_job", "state", "waiting", "capacity", "customer"); v < 2 {
		t.Errorf("%s: %v jobs wait, want the two seeded", when, v)
	}
	if v, _ := served.Value("stackweaver_launchers", "kind", "hosted", "status", "online"); v < 1 {
		t.Errorf("%s: %v hosted launchers are online, want the one seeded", when, v)
	}
}
