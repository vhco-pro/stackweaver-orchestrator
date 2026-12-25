// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

// TestClientAddressSettingsRefuseInvalidValues: a proxy count that is not a whole number of 1 or
// more, and a proxy entry that is not a CIDR or an address, are errors that name the setting. The
// API's main ends on that error before it serves.
func TestClientAddressSettingsRefuseInvalidValues(t *testing.T) {
	for _, tc := range []struct {
		name, trusted, hops, wantErr string
	}{
		{name: "both empty"},
		{name: "ranges only", trusted: "10.0.0.0/8, 192.168.0.0/16 ,fd00::/8,203.0.113.4"},
		{name: "count only", hops: "2"},
		{name: "count with spaces", trusted: "10.0.0.0/8", hops: " 3 "},
		{name: "zero count", trusted: "10.0.0.0/8", hops: "0", wantErr: "TRUSTED_PROXY_HOPS"},
		{name: "zero count without ranges", hops: "0", wantErr: "TRUSTED_PROXY_HOPS"},
		{name: "negative count", hops: "-1", wantErr: "TRUSTED_PROXY_HOPS"},
		{name: "fractional count", hops: "1.5", wantErr: "TRUSTED_PROXY_HOPS"},
		{name: "count that is not a number", hops: "two", wantErr: "TRUSTED_PROXY_HOPS"},
		{name: "range that is not a CIDR", trusted: "10.0.0.0/8,10.0.0.0/33", wantErr: "TRUSTED_PROXIES"},
		{name: "entry that is not an address", trusted: "ingress-nginx", wantErr: "TRUSTED_PROXIES"},
		{name: "IPv4-mapped range", trusted: "::ffff:10.0.0.0/104", wantErr: "TRUSTED_PROXIES"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClientAddressPolicy(tc.trusted, tc.hops)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one naming %s", err, tc.wantErr)
			}
		})
	}
}

// TestZeroClientAddressPolicyTrustsNoProxy: the zero value, which a router falls back to, attributes
// every request to its direct peer.
func TestZeroClientAddressPolicyTrustsNoProxy(t *testing.T) {
	peer := netip.MustParseAddr("10.42.0.7")
	header := http.Header{"X-Forwarded-For": {"192.168.1.50"}}
	if got := (ClientAddressPolicy{}).resolve(peer, header); got != peer {
		t.Fatalf("resolved %s, want the direct peer %s", got, peer)
	}
}

// TestProxyCountWarning: when the resolved address is itself a trusted proxy and the header holds
// more entries, the policy warns once per interval, naming the setting and its value and nothing the
// request carried.
func TestProxyCountWarning(t *testing.T) {
	newPolicy := func(t *testing.T, hops string, warnings *[]string) ClientAddressPolicy {
		t.Helper()
		p, err := NewClientAddressPolicy("10.0.0.0/8", hops)
		if err != nil {
			t.Fatal(err)
		}
		p.warn = func(format string, args ...any) { *warnings = append(*warnings, fmt.Sprintf(format, args...)) }
		return p
	}
	peer := netip.MustParseAddr("10.42.0.7")
	xff := func(v string) http.Header { return http.Header{"X-Forwarded-For": {v}} }

	t.Run("more proxies than the count", func(t *testing.T) {
		var warnings []string
		p := newPolicy(t, "", &warnings)
		for range 3 {
			if got := p.resolve(peer, xff("203.0.113.77, 10.0.0.5")); got != netip.MustParseAddr("10.0.0.5") {
				t.Fatalf("resolved %s, want 10.0.0.5", got)
			}
		}
		if len(warnings) != 1 {
			t.Fatalf("got %d warnings for three requests inside one interval, want 1: %q", len(warnings), warnings)
		}
		w := warnings[0]
		if !strings.Contains(w, "TRUSTED_PROXY_HOPS") || !strings.Contains(w, "it is 1 now") {
			t.Fatalf("warning does not name the setting and its value: %q", w)
		}
		for _, fromRequest := range []string{"203.0.113.77", "10.0.0.5", "10.42.0.7"} {
			if strings.Contains(w, fromRequest) {
				t.Fatalf("warning carries %s from the request: %q", fromRequest, w)
			}
		}
		// The next interval warns again.
		p.warned.Store(p.warned.Load() - int64(hopWarningInterval.Seconds()) - 1)
		p.resolve(peer, xff("203.0.113.77, 10.0.0.5"))
		if len(warnings) != 2 {
			t.Fatalf("got %d warnings after the interval passed, want 2", len(warnings))
		}
	})

	for _, tc := range []struct{ name, hops, header string }{
		{name: "a client outside the trusted ranges", header: "198.51.100.1, 203.0.113.77"},
		{name: "a trusted address with nothing to its left", header: "10.0.0.5"},
		{name: "a count that reaches the client", hops: "2", header: "203.0.113.77, 10.0.0.5"},
	} {
		t.Run("silent for "+tc.name, func(t *testing.T) {
			var warnings []string
			newPolicy(t, tc.hops, &warnings).resolve(peer, xff(tc.header))
			if len(warnings) != 0 {
				t.Fatalf("unexpected warning: %q", warnings)
			}
		})
	}
}
