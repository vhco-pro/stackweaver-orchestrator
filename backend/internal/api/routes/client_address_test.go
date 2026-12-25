// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

const privateRanges = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// TestClientAddressCountsProxiesFromTheRight pins the rule every reader of c.ClientIP() relies on:
// the forwarding header counts only when the direct peer is a trusted proxy, and then the address is
// the entry the nearest TRUSTED_PROXY_HOPS proxies wrote, counted from the right. Entries further
// left are never read, and anything that does not fit falls back to the direct peer.
func TestClientAddressCountsProxiesFromTheRight(t *testing.T) {
	const proxy = "10.42.0.7:4444"
	cases := []struct {
		name    string
		trusted string
		hops    string
		peer    string
		xff     []string // one element per X-Forwarded-For header line
		realIP  string
		want    string
	}{
		{name: "one proxy that replaces the header", trusted: privateRanges, peer: proxy, xff: []string{"192.168.1.50"}, want: "192.168.1.50"},
		{name: "one proxy that appends to the header", trusted: privateRanges, peer: proxy, xff: []string{"10.9.9.9, 192.168.1.50"}, want: "192.168.1.50"},
		{name: "one proxy that appends, public client", trusted: privateRanges, peer: proxy, xff: []string{"10.9.9.9, 203.0.113.7"}, want: "203.0.113.7"},
		{name: "an explicit count of one", trusted: privateRanges, hops: "1", peer: proxy, xff: []string{"198.51.100.1, 192.168.1.50"}, want: "192.168.1.50"},
		{name: "two appending proxies at a count of one", trusted: privateRanges, peer: proxy, xff: []string{"203.0.113.7, 10.0.0.5"}, want: "10.0.0.5"},
		{name: "two appending proxies at a count of two", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"203.0.113.7, 10.0.0.5"}, want: "203.0.113.7"},
		{name: "two appending proxies at a count of two, longer header", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"198.51.100.1, 192.168.1.50, 10.0.0.5"}, want: "192.168.1.50"},
		{name: "count of two, request that entered at the nearest proxy", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"10.9.9.9, 203.0.113.7"}, want: "203.0.113.7"},
		{name: "fewer entries than the count", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"10.0.0.5"}, want: "10.42.0.7"},
		{name: "fewer entries than a count of three", trusted: privateRanges, hops: "3", peer: proxy, xff: []string{"10.9.9.9, 10.0.0.5"}, want: "10.42.0.7"},
		{name: "malformed last entry", trusted: privateRanges, peer: proxy, xff: []string{"10.9.9.9, not-an-address"}, want: "10.42.0.7"},
		{name: "empty last entry", trusted: privateRanges, peer: proxy, xff: []string{"10.9.9.9,"}, want: "10.42.0.7"},
		{name: "empty header", trusted: privateRanges, peer: proxy, xff: []string{""}, realIP: "10.9.9.9", want: "10.42.0.7"},
		{name: "malformed entry inside the count", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"203.0.113.7, bogus"}, want: "10.42.0.7"},
		{name: "malformed entry at the count", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"bogus, 10.0.0.5"}, want: "10.42.0.7"},
		{name: "several header lines are read in order", trusted: privateRanges, peer: proxy, xff: []string{"10.9.9.9", "192.168.1.50"}, want: "192.168.1.50"},
		{name: "several header lines at a count of two", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"198.51.100.1, 203.0.113.7", "10.0.0.5"}, want: "203.0.113.7"},
		{name: "entry with a port", trusted: privateRanges, peer: proxy, xff: []string{"192.168.1.50:51234"}, want: "192.168.1.50"},
		{name: "IPv6 entry", trusted: privateRanges, peer: proxy, xff: []string{"10.9.9.9, 2001:db8::1"}, want: "2001:db8::1"},
		{name: "IPv6 entry with a port", trusted: privateRanges, peer: proxy, xff: []string{"[2001:db8::1]:51234"}, want: "2001:db8::1"},
		{name: "IPv6 proxy and range", trusted: "fd00::/8", peer: "[fd00::7]:4444", xff: []string{"2001:db8::9, 2001:db8::1"}, want: "2001:db8::1"},
		{name: "IPv6 proxies at a count of two", trusted: "fd00::/8", hops: "2", peer: "[fd00::7]:4444", xff: []string{"2001:db8::1, fd00::5"}, want: "2001:db8::1"},
		{name: "IPv4 proxy on an IPv6 socket", trusted: privateRanges, peer: "[::ffff:10.42.0.7]:4444", xff: []string{"192.168.1.50"}, want: "192.168.1.50"},
		{name: "a single trusted address", trusted: "10.42.0.7", peer: proxy, xff: []string{"192.168.1.50"}, want: "192.168.1.50"},
		{name: "direct peer outside the trusted ranges", trusted: privateRanges, peer: "203.0.113.7:4444", xff: []string{"10.9.9.9"}, realIP: "10.9.9.9", want: "203.0.113.7"},
		{name: "no proxy trusted", peer: proxy, xff: []string{"192.168.1.50"}, realIP: "192.168.1.50", want: "10.42.0.7"},
		{name: "no proxy trusted, count set", hops: "2", peer: proxy, xff: []string{"203.0.113.7, 10.0.0.5"}, want: "10.42.0.7"},
		{name: "no forwarding header from a trusted proxy", trusted: privateRanges, peer: proxy, want: "10.42.0.7"},
		{name: "X-Real-IP is not read without X-Forwarded-For", trusted: privateRanges, peer: proxy, realIP: "192.168.1.50", want: "10.42.0.7"},
		{name: "X-Real-IP is not read beside X-Forwarded-For", trusted: privateRanges, peer: proxy, xff: []string{"192.168.1.50"}, realIP: "10.9.9.9", want: "192.168.1.50"},
		{name: "X-Real-IP is not read at a count of two", trusted: privateRanges, hops: "2", peer: proxy, realIP: "192.168.1.50", want: "10.42.0.7"},
		// A known limit of ranges that cover more than the proxies: at a count above one, a request
		// that enters at the nearest proxy from an address inside the trusted ranges reads like one
		// that passed two proxies. Listing only proxy addresses, as in the next case, closes it.
		{name: "count of two, broad ranges, request that entered at the nearest proxy from inside them", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"10.9.9.9, 192.168.1.50"}, want: "10.9.9.9"},
		{name: "count of two, only the proxies listed, same request", trusted: "10.42.0.7,10.0.0.5", hops: "2", peer: proxy, xff: []string{"10.9.9.9, 192.168.1.50"}, want: "192.168.1.50"},
		{name: "several header lines at a count of two, where one line alone gives another answer", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"198.51.100.1, 10.0.0.6", "203.0.113.7", "10.0.0.5"}, want: "203.0.113.7"},
		{name: "IPv4-mapped entry", trusted: privateRanges, peer: proxy, xff: []string{"::ffff:192.168.1.50"}, want: "192.168.1.50"},
		{name: "IPv4-mapped proxy entry at a count of two", trusted: privateRanges, hops: "2", peer: proxy, xff: []string{"203.0.113.7, ::ffff:10.0.0.5"}, want: "203.0.113.7"},
		{name: "entry with a zone", trusted: privateRanges, peer: proxy, xff: []string{"fe80::1%eth0"}, want: "fe80::1"},
		{name: "bracketed entry without a port", trusted: privateRanges, peer: proxy, xff: []string{"[2001:db8::1]"}, want: "10.42.0.7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TRUSTED_PROXIES", tc.trusted)
			t.Setenv("TRUSTED_PROXY_HOPS", tc.hops)
			r := probeRouter(t, stubPinger{}, &bytes.Buffer{})
			r.GET("/address", func(c *gin.Context) { c.String(http.StatusOK, c.ClientIP()) })

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/address", nil)
			req.RemoteAddr = tc.peer
			for _, line := range tc.xff {
				req.Header.Add("X-Forwarded-For", line)
			}
			if tc.realIP != "" {
				req.Header.Set("X-Real-IP", tc.realIP)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK || w.Body.String() != tc.want {
				t.Fatalf("client address = %d %q, want %q", w.Code, w.Body.String(), tc.want)
			}
		})
	}
}

// TestClientAddressKeysTheLimiterAndTheRequestLog proves the readers ahead of the handlers see the
// resolved address too: two requests of one client share a limiter bucket whatever the header's
// left side says, and the request log names the client.
func TestClientAddressKeysTheLimiterAndTheRequestLog(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", privateRanges)
	t.Setenv("TRUSTED_PROXY_HOPS", "")
	var log bytes.Buffer
	r := probeRouter(t, stubPinger{}, &log)
	r.GET("/address", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	send := func(leftmost string) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/address", nil)
		req.RemoteAddr = "10.42.0.7:4444"
		req.Header.Set("X-Forwarded-For", leftmost+", 192.168.1.50")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	if got := send("198.51.100.1"); got != http.StatusNoContent {
		t.Fatalf("first request = %d, want 204", got)
	}
	if got := send("198.51.100.2"); got != http.StatusTooManyRequests {
		t.Fatalf("second request of the same client = %d, want 429 from its one-token bucket", got)
	}
	if !bytes.Contains(log.Bytes(), []byte("192.168.1.50")) || bytes.Contains(log.Bytes(), []byte("198.51.100.")) {
		t.Fatalf("request log does not name the client only:\n%s", log.String())
	}
}

// TestOnlyTheClientAddressPolicyReadsForwardingHeaders keeps the rule in one place: outside
// middleware/client_address.go no backend source names an address-forwarding header, reads a
// request's remote address or changes gin's proxy trust, so readers get the address through
// c.ClientIP(). It is a text check of string literals and selectors, not a proof.
func TestOnlyTheClientAddressPolicyReadsForwardingHeaders(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	allowed := map[string][]string{
		filepath.Join("internal", "api", "middleware", "client_address.go"): {`"x-forwarded-for"`, ".remoteaddr"},
	}
	// Compared case-folded. A header name assembled at run time is beyond a text guard.
	banned := []string{
		`"x-forwarded-for"`, `"x-real-ip"`, `"forwarded"`, `"true-client-ip"`, `"cf-connecting-ip"`,
		".remoteaddr", ".remoteip()", "settrustedproxies(", "trustedplatform", "remoteipheaders", "forwardedbyclientip", ".appengine",
	}
	// The one call that switches gin's own trust off.
	const trustOff = "r.settrustedproxies(nil)"
	routerFile := filepath.Join("internal", "api", "routes", "routes.go")
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		src, err := os.ReadFile(path) //nolint:gosec // a source file of this module
		if err != nil {
			return err
		}
		seen++
		text := strings.ToLower(string(src))
		if rel == routerFile {
			if strings.Count(text, trustOff) != 1 {
				t.Errorf("%s must switch gin's proxy trust off exactly once with SetTrustedProxies(nil)", rel)
			}
			text = strings.Replace(text, trustOff, "", 1)
		}
		for _, token := range banned {
			if strings.Contains(text, token) && !slices.Contains(allowed[rel], token) {
				t.Errorf("%s uses %s; read the client address with c.ClientIP() instead", rel, token)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 {
		t.Fatalf("walked %d source files from %s; the guard is not looking at the backend module", seen, root)
	}
}
