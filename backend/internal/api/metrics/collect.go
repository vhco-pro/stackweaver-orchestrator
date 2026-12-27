// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"sync"
	"time"

	"github.com/michielvha/logger"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	// collectorConns is one connection for each collector.
	collectorConns = 2
	// collectTimeout is what one collector gets. They run beside each other, so it is also what the
	// database can add to a scrape.
	collectTimeout = 2 * time.Second
	// statementTimeout is where the server ends a statement itself. A collector that gives up asks it
	// to, but that request can be lost with the connection, and the statement would run on.
	statementTimeout = collectTimeout + 500*time.Millisecond
	// lockTimeout is shorter than either, so that a locked table is reported as one.
	lockTimeout = collectTimeout - 500*time.Millisecond
	// reuseFor is how long a result answers further scrapes.
	reuseFor = 5 * time.Second
)

var successDesc = prometheus.NewDesc("stackweaver_metrics_collect_success",
	"Whether the numbers of a collector could be read from the database. At 0 its gauges are absent.",
	[]string{"collector"}, nil)

// OpenDatabase returns the handle for CollectDatabase, over the connector of the request pool. Its
// connections are its own, so a scrape takes none from requests or the readiness check, and they log
// in again after lifetime, as the pool's do. The server ends what runs on them past statementTimeout
// or waits for a lock past lockTimeout. It does not connect; the first scrape does.
func OpenDatabase(connector driver.Connector, lifetime time.Duration) *sql.DB {
	db := sql.OpenDB(limitedConnector{connector})
	db.SetMaxOpenConns(collectorConns)
	db.SetMaxIdleConns(collectorConns)
	db.SetConnMaxLifetime(lifetime)
	return db
}

// limitedConnector opens the connections of a connector with the collector's limits on the server.
type limitedConnector struct{ driver.Connector }

func (c limitedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	execer, ok := conn.(driver.ExecerContext)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("limiting the statements of a %T: it runs none without preparing it", conn)
	}
	limits := fmt.Sprintf("SET statement_timeout = %d; SET lock_timeout = %d", statementTimeout.Milliseconds(), lockTimeout.Milliseconds())
	if _, err := execer.ExecContext(ctx, limits, nil); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("limiting the statements of the connection: %w", err)
	}
	return conn, nil
}

// CollectDatabase adds the work and launcher gauges, read from db when a scrape asks for them. Close
// closes db.
func (m *Metrics) CollectDatabase(db *sql.DB) {
	m.collected = db
	m.registry.MustRegister(&databaseCollector{db: db, parts: [collectorConns]collectorPart{
		{name: "work", collect: collectWork},
		{name: "launchers", collect: collectLaunchers},
	}})
}

// Close closes the handle of CollectDatabase, once no scrape is left.
func (m *Metrics) Close() error {
	if m.collected == nil {
		return nil
	}
	return m.collected.Close()
}

// databaseCollector reads the gauges for one scrape at a time. Scrapes that arrive meanwhile wait for
// that result, and for reuseFor every scrape gets it.
type databaseCollector struct {
	db *sql.DB

	mu     sync.Mutex
	parts  [collectorConns]collectorPart
	readAt time.Time
	result []prometheus.Metric
}

// collectorPart is a collector that succeeds or fails apart from the others.
type collectorPart struct {
	name    string
	collect func(context.Context, *sql.DB) ([]prometheus.Metric, error)
	failing bool
	gauges  []prometheus.Metric
}

func (c *databaseCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{workDesc, oldestWaitingDesc, launchersDesc, slotsDesc, successDesc} {
		ch <- d
	}
}

func (c *databaseCollector) Collect(ch chan<- prometheus.Metric) {
	for _, metric := range c.current() {
		ch <- metric
	}
}

func (c *databaseCollector) current() []prometheus.Metric {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.readAt.IsZero() && time.Since(c.readAt) < reuseFor {
		return c.result
	}
	var wg sync.WaitGroup
	for i := range c.parts {
		wg.Go(func() { c.parts[i].read(c.db) })
	}
	wg.Wait()
	c.result = nil
	for _, p := range c.parts {
		c.result = append(c.result, p.gauges...)
	}
	c.readAt = time.Now()
	return c.result
}

// read replaces the gauges of p. After a failure they are the success of 0 alone: old numbers or
// zeros would look like an answer.
func (p *collectorPart) read(db *sql.DB) {
	// No scrape's context: the result is for every scrape that waits.
	ctx, cancel := context.WithTimeout(context.Background(), collectTimeout)
	defer cancel()
	gauges, err := p.collect(ctx, db)
	success := 1.0
	if err != nil {
		gauges, success = nil, 0
		// Said once, not at every scrape until the database is back.
		if !p.failing {
			logger.Warnf("Collecting the %s metrics: %v", p.name, err)
		}
	}
	p.failing = err != nil
	gauges = append(gauges, prometheus.MustNewConstMetric(successDesc, prometheus.GaugeValue, success, p.name))
	p.gauges = gauges
}
