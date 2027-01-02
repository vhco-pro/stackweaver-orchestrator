// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/api/routes"
	"github.com/michielvha/stackweaver/core/queue"
)

const (
	requestsTotal   = "stackweaver_http_requests_total"
	requestDuration = "stackweaver_http_request_duration_seconds"
)

// measuredAPI serves the API's own router, measured as the API measures it, with a few routes added
// that answer as handlers can.
func measuredAPI(t *testing.T) (*metrics.Metrics, *gin.Engine, *httptest.Server) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("STORAGE_BACKEND", "disabled")
	t.Setenv("DEV_INSECURE_KEY", "1")
	gin.DefaultWriter, gin.DefaultErrorWriter = io.Discard, io.Discard
	r, _ := routes.SetupRoutes(nil, nil, nil, queue.Prepared{}, nil, nil, nil, nil, nil, nil, nil, nil)
	r.GET("/measured/:id", func(c *gin.Context) { c.String(http.StatusOK, "found") })
	r.POST("/measured/:id", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	r.GET("/measured/:id/absent", func(c *gin.Context) { c.String(http.StatusNotFound, "absent") })
	r.GET("/measured/:id/panics", func(*gin.Context) { panic("before the answer") })
	r.GET("/measured/:id/breaks", func(c *gin.Context) {
		c.String(http.StatusOK, "the first part")
		c.Writer.Flush()
		panic("after the answer began")
	})
	r.Handle("PROPFIND", "/measured/:id", func(c *gin.Context) { c.Status(http.StatusMultiStatus) })
	m := metrics.New()
	srv := httptest.NewServer(routes.Measured(r, m, nil))
	t.Cleanup(srv.Close)
	return m, r, srv
}

// request sends one request without following a redirect, and returns the status of the answer.
func request(t *testing.T, srv *httptest.Server, method, path string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	// An answer that is broken off ends in an error here, which is what the client should see.
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode
}

// TestHTTP_CountsEveryRequestOnce: a request is counted once under its method, its route's template
// and the status its client got, and timed under the same method and route.
func TestHTTP_CountsEveryRequestOnce(t *testing.T) {
	for _, tc := range []struct {
		name, method, path  string
		status              int
		label, route, coded string
	}{
		{"a route with a parameter", http.MethodGet, "/measured/acme", 200, "GET", "/measured/:id", "200"},
		{"an answer without a body", http.MethodPost, "/measured/acme", 204, "POST", "/measured/:id", "204"},
		{"a handler that answers 404", http.MethodGet, "/measured/acme/absent", 404, "GET", "/measured/:id/absent", "404"},
		{"a path no route takes", http.MethodGet, "/nothing/acme", 404, "GET", "unmatched", "404"},
		{"a method no route takes", http.MethodDelete, "/measured/acme", 404, "DELETE", "unmatched", "404"},
		{"the router's redirect", http.MethodGet, "/measured/acme/", 301, "GET", "unmatched", "301"},
		{"a panic before the answer", http.MethodGet, "/measured/acme/panics", 500, "GET", "/measured/:id/panics", "500"},
		{"a panic after the answer began", http.MethodGet, "/measured/acme/breaks", 200, "GET", "/measured/:id/breaks", "200"},
		{"a method outside the set", "PROPFIND", "/measured/acme", 207, "other", "/measured/:id", "207"},
		{"a made up method", "ACME", "/measured/acme", 404, "other", "unmatched", "404"},
		{"a route of the API that refuses", http.MethodGet, "/api/v2/organizations/acme", 0, "GET", "/api/v2/organizations/:name", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, srv := measuredAPI(t)
			got := request(t, srv, tc.method, tc.path)
			code := tc.coded
			if tc.status == 0 {
				code = strconv.Itoa(got)
			} else if got != tc.status {
				t.Fatalf("answered %d, want %d", got, tc.status)
			}

			served := metricstest.Scrape(t, m.Handler())
			if n := len(served[requestsTotal].GetMetric()); n != 1 {
				t.Errorf("one request made %d series: %v", n, served[requestsTotal])
			}
			if v, ok := served.Value(requestsTotal, "method", tc.label, "route", tc.route, "code", code); !ok || v != 1 {
				t.Errorf("counted %v (served: %t) for %s %s %s, want 1: %v", v, ok, tc.label, tc.route, code, served[requestsTotal])
			}
			if n := len(served[requestDuration].GetMetric()); n != 1 {
				t.Errorf("one request made %d histograms: %v", n, served[requestDuration])
			}
			if v, ok := served.Value(requestDuration, "method", tc.label, "route", tc.route); !ok || v != 1 {
				t.Errorf("timed %v (served: %t) for %s %s, want 1", v, ok, tc.label, tc.route)
			}
		})
	}
}

// TestHTTP_AClientThatLeft: a request whose client is gone before it has a status got none, whatever the
// handler does afterwards. A status the client was sent stays the one that is counted.
func TestHTTP_AClientThatLeft(t *testing.T) {
	flushed := func(c *gin.Context) {
		c.Status(http.StatusAccepted)
		c.Writer.Flush()
	}
	nothing := func(*gin.Context) {}
	for _, tc := range []struct {
		name          string
		before, after gin.HandlerFunc
		code          string
	}{
		{"no answer", nothing, nothing, "499"},
		{"an error nobody reads", nothing, func(c *gin.Context) { c.String(http.StatusInternalServerError, "canceled") }, "499"},
		{"a status alone", nothing, func(c *gin.Context) { c.AbortWithStatus(http.StatusServiceUnavailable) }, "499"},
		{"a flush nobody reads", nothing, flushed, "499"},
		{"a panic", nothing, func(*gin.Context) { panic("the client is gone") }, "499"},
		{"an answer that had begun", flushed, nothing, "202"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, r, srv := measuredAPI(t)
			started := make(chan struct{})
			r.GET("/measured/:id/left", func(c *gin.Context) {
				tc.before(c)
				close(started)
				<-c.Request.Context().Done()
				tc.after(c)
			})
			conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if _, err := io.WriteString(conn, "GET /measured/acme/left HTTP/1.1\r\nHost: api\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			<-started
			_ = conn.Close()
			// Close waits for the request to end, and with it for its count.
			srv.Close()

			served := metricstest.Scrape(t, m.Handler())
			if v, _ := served.Value(requestsTotal, "method", "GET", "route", "/measured/:id/left", "code", tc.code); v != 1 || len(served[requestsTotal].GetMetric()) != 1 {
				t.Errorf("counted %v, want one request with code %s", served[requestsTotal], tc.code)
			}
			if v, _ := served.Value(requestDuration, "method", "GET", "route", "/measured/:id/left"); v != 1 {
				t.Errorf("timed %v times, want once", v)
			}
		})
	}
}

// TestHTTP_LeavesOutTheProbes: the kubelet's requests are not traffic. Only the exact paths are left
// out: the redirect of one with a slash behind it is a request like another.
func TestHTTP_LeavesOutTheProbes(t *testing.T) {
	m, _, srv := measuredAPI(t)
	for _, path := range []string{"/livez", "/readyz", "/health"} {
		request(t, srv, http.MethodGet, path)
		request(t, srv, http.MethodHead, path)
	}
	served := metricstest.Scrape(t, m.Handler())
	if len(served[requestsTotal].GetMetric()) != 0 || len(served[requestDuration].GetMetric()) != 0 {
		t.Errorf("the probes are counted: %v", served[requestsTotal])
	}
	request(t, srv, http.MethodGet, "/livez/")
	if v, _ := metricstest.Scrape(t, m.Handler()).Value(requestsTotal, "method", "GET", "route", "unmatched", "code", "301"); v != 1 {
		t.Errorf("the redirect of /livez/ is counted %v times, want 1", v)
	}
}

// TestHTTP_KeepsStreaming: a handler that flushes still reaches its client before it ends.
func TestHTTP_KeepsStreaming(t *testing.T) {
	_, r, srv := measuredAPI(t)
	release := make(chan struct{})
	r.GET("/measured/:id/stream", func(c *gin.Context) {
		first := true
		c.Stream(func(w io.Writer) bool {
			if !first {
				<-release
				return false
			}
			first = false
			_, _ = io.WriteString(w, "first\n")
			return true
		})
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/measured/acme/stream", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	defer close(release)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if line, err := bufio.NewReader(res.Body).ReadString('\n'); err != nil || line != "first\n" {
		t.Errorf("read %q (%v) while the handler ran, want its first line", line, err)
	}
}
