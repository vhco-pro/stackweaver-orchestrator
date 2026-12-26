// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// stubResolver answers from its maps, each lookup after delay unless its context ends first.
type stubResolver struct {
	names     map[string][]string
	addresses map[string][]string
	delay     time.Duration
	forward   int
}

func (r *stubResolver) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(r.delay):
		return nil
	}
}

func (r *stubResolver) LookupAddr(ctx context.Context, address string) ([]string, error) {
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	if names, ok := r.names[address]; ok {
		return names, nil
	}
	return nil, errors.New("no such host")
}

func (r *stubResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	r.forward++
	if err := r.wait(ctx); err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	for _, address := range r.addresses[host] {
		addresses = append(addresses, netip.MustParseAddr(address))
	}
	if len(addresses) == 0 {
		return nil, errors.New("no such host")
	}
	return addresses, nil
}

// AC-08: whoever runs the reverse zone of an address can give it any name, so a name counts only when
// it leads back.
func TestCallerNames_ForwardConfirmed(t *testing.T) {
	const address = "192.0.2.7"
	for _, tt := range []struct {
		name      string
		names     []string
		addresses map[string][]string
		want      []string
		lookups   int
	}{
		{"a name that resolves back", []string{"web1.example.test."}, map[string][]string{"web1.example.test.": {"198.51.100.1", address}}, []string{"web1.example.test"}, 1},
		{"a name that resolves back in another spelling", []string{"web1.example.test."}, map[string][]string{"web1.example.test.": {"::ffff:" + address}}, []string{"web1.example.test"}, 1},
		{"a name that resolves elsewhere", []string{"db1.example.test."}, map[string][]string{"db1.example.test.": {"198.51.100.1"}}, nil, 1},
		{"a name that does not resolve", []string{"db1.example.test."}, nil, nil, 1},
		{"one of two", []string{"db1.example.test.", "web1.example.test."}, map[string][]string{"web1.example.test.": {address}}, []string{"web1.example.test"}, 2},
		{"at most four are looked up", []string{"a.", "b.", "c.", "d.", "web1.example.test."}, map[string][]string{"web1.example.test.": {address}}, nil, 4},
		{"no name", nil, nil, nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resolver := &stubResolver{names: map[string][]string{address: tt.names}, addresses: tt.addresses}
			if got := newCallerNames(resolver).confirmed(t.Context(), netip.MustParseAddr(address)); !slices.Equal(got, tt.want) {
				t.Errorf("confirmed names = %q, want %q", got, tt.want)
			}
			if resolver.forward != tt.lookups {
				t.Errorf("%d names were looked up, want %d", resolver.forward, tt.lookups)
			}
		})
	}
}

// AC-09: all lookups of one request share the deadline.
func TestCallerNames_ShareOneDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const address = "192.0.2.7"
		resolver := &stubResolver{
			names:     map[string][]string{address: {"web1.", "web2.", "web3."}},
			addresses: map[string][]string{"web1.": {address}, "web2.": {address}, "web3.": {address}},
			delay:     1250 * time.Millisecond,
		}
		start := time.Now()
		got := newCallerNames(resolver).confirmed(t.Context(), netip.MustParseAddr(address))
		if elapsed := time.Since(start); elapsed != 3*time.Second || !slices.Equal(got, []string{"web1"}) {
			t.Errorf("after %s the names are %q, want web1 after 3s", elapsed, got)
		}
	})
}
