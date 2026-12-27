// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics

import (
	"bufio"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// otherMethod stands for every method outside httpMethods, which a caller can make up.
	otherMethod = "other"
	// unmatchedRoute stands for a request that no route took: an unknown path, which can hold
	// anything, or a redirect of the router.
	unmatchedRoute = "unmatched"
	// clientLeft is the code of a request whose client was gone before it had a status. No client gets
	// it; proxies use the number for the same thing. Whatever the handler does then is no answer: gin
	// writes a 200 for one that just returns, as a lost long poll does.
	clientLeft = 499
)

var httpMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions,
}

type httpMetrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func newHTTPMetrics() httpMetrics {
	return httpMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stackweaver_http_requests_total",
			Help: "HTTP requests the API answered, by method, route template and the status code sent, or 499 when the client left before one was. The probe endpoints are not counted.",
		}, []string{"method", "route", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "stackweaver_http_request_duration_seconds",
			Help:    "Time the API took to answer an HTTP request, by method and route template. The probe endpoints are not timed.",
			Buckets: []float64{0.005, 0.025, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, []string{"method", "route"}),
	}
}

// MeasureHTTP counts and times every request next answers, except those for a path of skip. It goes
// around the router and not into its middleware, because the router answers some requests, such as
// the redirect of a trailing slash, before any middleware runs.
func (m *Metrics) MeasureHTTP(next http.Handler, skip ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains(skip, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		method := r.Method
		if !slices.Contains(httpMethods, method) {
			method = otherMethod
		}
		sent := &measuredWriter{ResponseWriter: w, gone: r.Context().Err, route: unmatchedRoute}
		start := time.Now()
		// Deferred, because an answer that is broken off leaves the handler in a panic.
		defer func() {
			m.http.requests.WithLabelValues(method, sent.route, strconv.Itoa(sent.statusSent())).Inc()
			m.http.duration.WithLabelValues(method, sent.route).Observe(time.Since(start).Seconds())
		}()
		next.ServeHTTP(sent, r)
		sent.returned = true
	})
}

// KeepRoute records the template of the route that took the request w answers. It does nothing when
// the request is not measured.
func KeepRoute(w http.ResponseWriter, template string) {
	for w != nil {
		if m, ok := w.(*measuredWriter); ok {
			m.route = template
			return
		}
		wrapped, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return
		}
		w = wrapped.Unwrap()
	}
}

// measuredWriter remembers the route of a request and the status of its answer.
type measuredWriter struct {
	http.ResponseWriter
	// gone is the error of the request's context, which the server cancels when the client leaves.
	gone     func() error
	route    string
	status   int
	returned bool
}

// keep remembers the first status that is written.
func (w *measuredWriter) keep(status int) {
	if w.status != 0 {
		return
	}
	if w.gone() != nil {
		status = clientLeft
	}
	w.status = status
}

func (w *measuredWriter) WriteHeader(status int) {
	// An informational answer comes before the real one, except the switch to another protocol.
	if status >= http.StatusOK || status == http.StatusSwitchingProtocols {
		w.keep(status)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *measuredWriter) Write(b []byte) (int, error) {
	w.keep(http.StatusOK)
	return w.ResponseWriter.Write(b)
}

// Flush is what gin's writer looks for before it streams; flushing sends the header.
func (w *measuredWriter) Flush() {
	w.keep(http.StatusOK)
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Hijack and CloseNotify are here because gin's writer asserts them on the writer it wraps, and a
// handler that uses one would otherwise panic only while metrics are on.
func (w *measuredWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *measuredWriter) CloseNotify() <-chan bool {
	return w.ResponseWriter.(http.CloseNotifier).CloseNotify() //nolint:staticcheck // SA1019: gin's Context.Stream calls it
}

// Unwrap gives http.ResponseController the writer below.
func (w *measuredWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// statusSent is the status the client got, or clientLeft. The server sends 200 for a handler that
// returned without one. A handler that panicked before it sent anything has its connection closed without an
// answer, and counts as a 500.
func (w *measuredWriter) statusSent() int {
	switch {
	case w.status != 0:
		return w.status
	case w.gone() != nil:
		return clientLeft
	case w.returned:
		return http.StatusOK
	default:
		return http.StatusInternalServerError
	}
}
