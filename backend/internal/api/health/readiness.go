// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package health serves the API's probe endpoints and the healthcheck command that probes them.
//
// /livez reports that the process answers. /readyz also reports a dependency the server names with
// Requiring, and otherwise whether the API can ping Postgres within
// ReadinessTimeout on a connection kept for the probe, so a full request pool does not fail it. Concurrent /readyz requests share one ping, and a finished
// ping answers for ReadinessResultLifetime, so one connection is enough however many callers
// probe it. Neither handler logs, and no error text reaches a response.
package health

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// ReadinessTimeout bounds a /readyz ping, counted from when the ping starts.
const ReadinessTimeout = 2 * time.Second

// ReadinessResultLifetime is how long a finished ping answers later /readyz requests without a new one.
const ReadinessResultLifetime = time.Second

// Pinger is the one method readiness needs from the probe's connection; *sql.DB satisfies it.
type Pinger interface {
	PingContext(ctx context.Context) error
}

var (
	okBody          = []byte(`{"status":"ok"}`)
	unavailableBody = []byte(`{"status":"unavailable","failing":["postgres"]}`)
)

// Readiness answers /readyz from one PingContext call on the probe's connection, shared by every request
// that arrives while it runs and reused for ReadinessResultLifetime after it ends.
type Readiness struct {
	probe Pinger
	now   func() time.Time

	mu     sync.Mutex
	flight *check    // the ping in progress, or nil
	last   error     // the outcome of the last finished ping
	lastAt time.Time // when it finished; zero before the first
}

// check is one ping. It runs to its own deadline whatever its callers do, so callers that leave early
// cannot make readiness start pings faster than they finish.
type check struct {
	done chan struct{} // closed when err is set
	err  error
}

// notReady is a probe's failure that is not the database's: a dependency named by Requiring.
type notReady struct{ dependency string }

func (e notReady) Error() string { return e.dependency + " is not ready" }

type requiring struct {
	Pinger
	dependency string
	ready      func() bool
}

func (r requiring) PingContext(ctx context.Context) error {
	if err := r.Pinger.PingContext(ctx); err != nil {
		return err
	}
	if !r.ready() {
		return notReady{r.dependency}
	}
	return nil
}

// Requiring is probe that also fails, naming dependency in the answer, while ready reports false.
func Requiring(probe Pinger, dependency string, ready func() bool) Pinger {
	return requiring{probe, dependency, ready}
}

// NewReadiness returns the /readyz handler. probe is a handle that serves nothing else
// (repository.OpenProbe), so requests cannot take its connection.
func NewReadiness(probe Pinger) *Readiness {
	return &Readiness{probe: probe, now: time.Now}
}

// ServeHTTP answers 200 when the ping succeeded and 503 when it failed. A request that leaves before
// the ping ends stops waiting; the ping goes on for the requests that arrive after it.
func (r *Readiness) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if !r.lastAt.IsZero() && r.now().Sub(r.lastAt) < ReadinessResultLifetime {
		err := r.last
		r.mu.Unlock()
		respond(w, req, err)
		return
	}
	c := r.flight
	if c == nil {
		c = &check{done: make(chan struct{})}
		r.flight = c
		go r.ping(context.WithoutCancel(req.Context()), c)
	}
	r.mu.Unlock()

	select {
	case <-c.done:
		respond(w, req, c.err)
	case <-req.Context().Done():
		respond(w, req, req.Context().Err())
	}
}

// ping runs one check under ReadinessTimeout and records its outcome for later requests.
func (r *Readiness) ping(parent context.Context, c *check) {
	ctx, cancel := context.WithTimeout(parent, ReadinessTimeout)
	err := r.probe.PingContext(ctx)
	cancel()
	r.mu.Lock()
	c.err = err
	r.flight = nil
	r.last, r.lastAt = err, r.now()
	r.mu.Unlock()
	close(c.done)
}

func respond(w http.ResponseWriter, req *http.Request, err error) {
	if missing := (notReady{}); errors.As(err, &missing) {
		write(w, req, http.StatusServiceUnavailable, []byte(`{"status":"unavailable","failing":["`+missing.dependency+`"]}`))
		return
	}
	if err != nil {
		write(w, req, http.StatusServiceUnavailable, unavailableBody)
		return
	}
	write(w, req, http.StatusOK, okBody)
}

// Livez returns the /livez handler, which answers 200 whenever the process can serve a request.
func Livez() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		write(w, req, http.StatusOK, okBody)
	})
}

// write sends a probe answer: JSON, never cached, and no body for HEAD.
func write(w http.ResponseWriter, req *http.Request, code int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	// Set the length on both methods: net/http adds it to a GET answer by
	// itself, so without this a HEAD answer would carry one header less.
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	if req.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}
