// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
)

// countingDatabase answers every statement with no rows after a while, and counts what it is asked.
type countingDatabase struct {
	takes      time.Duration
	refuse     string // a statement that contains it fails
	open, most atomic.Int64
	launchers  atomic.Int64 // statements on the runners table alone, of which a collection has one
	statements atomic.Int64
}

func (d *countingDatabase) Connect(context.Context) (driver.Conn, error) {
	n := d.open.Add(1)
	for most := d.most.Load(); n > most && !d.most.CompareAndSwap(most, n); most = d.most.Load() {
	}
	return &countingConn{d}, nil
}
func (d *countingDatabase) Driver() driver.Driver { return nil }

type countingConn struct{ d *countingDatabase }

var errRefused = errors.New("refused")

func (*countingConn) Prepare(string) (driver.Stmt, error) { return nil, errRefused }
func (*countingConn) Begin() (driver.Tx, error)           { return nil, errRefused }
func (c *countingConn) Close() error                      { c.d.open.Add(-1); return nil }

// ExecContext takes the limits a connection is opened with.
func (*countingConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.ResultNoRows, nil
}

func (c *countingConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.d.statements.Add(1)
	if strings.Contains(query, "max_concurrent_jobs") {
		c.d.launchers.Add(1)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(c.d.takes):
	}
	if c.d.refuse != "" && strings.Contains(query, c.d.refuse) {
		return nil, errRefused
	}
	return noRows{}, nil
}

type noRows struct{}

func (noRows) Columns() []string         { return []string{"a", "b", "c", "d"} }
func (noRows) Close() error              { return nil }
func (noRows) Next([]driver.Value) error { return io.EOF }

// TestCollect_ManyScrapersShareOneCollection: however many scrape at once, the collection has two
// connections of its own, runs at most every five seconds and never touches the request pool.
func TestCollect_ManyScrapersShareOneCollection(t *testing.T) {
	collector, requests := &countingDatabase{takes: 50 * time.Millisecond}, &countingDatabase{}
	pool := sql.OpenDB(requests)
	t.Cleanup(func() { _ = pool.Close() })
	handle := metrics.OpenDatabase(collector, time.Minute)
	t.Cleanup(func() { _ = handle.Close() })
	m := metrics.New()
	m.DescribePool(pool)
	m.CollectDatabase(handle)
	h := m.Handler()

	const scrapers, during = 50, 12 * time.Second
	var scrapes, incomplete atomic.Int64
	ctx, cancel := context.WithTimeout(t.Context(), during)
	defer cancel()
	var wg sync.WaitGroup
	for range scrapers {
		wg.Go(func() {
			for ctx.Err() == nil {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", http.NoBody))
				scrapes.Add(1)
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `stackweaver_launcher_slots_configured{kind="hosted"} 0`) {
					incomplete.Add(1)
				}
				// A pause, so that this measures the sharing and not the machine.
				select {
				case <-ctx.Done():
				case <-time.After(20 * time.Millisecond):
				}
			}
		})
	}
	wg.Wait()

	t.Logf("%d scrapes, %d collections, %d statements, at most %d connections", scrapes.Load(), collector.launchers.Load(), collector.statements.Load(), collector.most.Load())
	if scrapes.Load() < 10*scrapers {
		t.Errorf("only %d scrapes ran, too few to compete", scrapes.Load())
	}
	if n := incomplete.Load(); n != 0 {
		t.Errorf("%d scrapes got no gauges", n)
	}
	if n := collector.most.Load(); n < 1 || n > 2 {
		t.Errorf("the collection had %d connections open at once, want one or two", n)
	}
	if n := collector.launchers.Load(); n < 2 || n > 3 {
		t.Errorf("%d collections in %s, want two or three", n, during)
	}
	if got, want := collector.statements.Load(), 4*collector.launchers.Load(); got != want {
		t.Errorf("%d statements, want four for each collection: %d", got, want)
	}
	if n := requests.most.Load(); n != 0 {
		t.Errorf("the scrapes opened %d connections of the request pool", n)
	}
}

// TestCollect_FailsApart: a collector that fails says so and leaves its gauges out, instead of zeros
// that look like nothing waiting. The other one and the rest of the endpoint are not affected.
func TestCollect_FailsApart(t *testing.T) {
	for _, tc := range []struct {
		name, refuse string
		takes        time.Duration
		want         map[string]float64
	}{
		{"both answer", "", 0, map[string]float64{"work": 1, "launchers": 1}},
		{"work fails", "FROM work_items", 0, map[string]float64{"work": 0, "launchers": 1}},
		{"launchers fail", "max_concurrent_jobs", 0, map[string]float64{"work": 1, "launchers": 0}},
		{"neither answers in time", "", time.Minute, map[string]float64{"work": 0, "launchers": 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handle := metrics.OpenDatabase(&countingDatabase{refuse: tc.refuse, takes: tc.takes}, time.Minute)
			t.Cleanup(func() { _ = handle.Close() })
			m := metrics.New()
			m.CollectDatabase(handle)
			start := time.Now()
			served := metricstest.Scrape(t, m.Handler())
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("the scrape took %s, want less than 3s", took)
			}
			got := served.Gauges("stackweaver_metrics_collect_success")
			for collector, want := range tc.want {
				if v, ok := got[collector]; !ok || v != want {
					t.Errorf("the success of %s is %v (served: %t), want %v", collector, v, ok, want)
				}
			}
			for name, collector := range map[string]string{"stackweaver_work": "work", "stackweaver_launchers": "launchers", "stackweaver_launcher_slots_configured": "launchers"} {
				if there := len(served[name].GetMetric()) > 0; there != (tc.want[collector] == 1) {
					t.Errorf("%s is served: %t, with the success of %s at %v", name, there, collector, tc.want[collector])
				}
			}
			if _, ok := served.Value("go_goroutines"); !ok {
				t.Error("the runtime metrics are gone")
			}
		})
	}
}
