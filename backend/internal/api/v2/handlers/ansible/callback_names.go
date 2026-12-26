// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	// lookupDeadline is how long all lookups of one callback take together.
	lookupDeadline = 3 * time.Second
	// maxCallerNames is how many of an address's names are looked up.
	maxCallerNames = 4
	// maxResolvingCallbacks is how many callbacks resolve names at a time.
	maxResolvingCallbacks = 8
)

// nameResolver is the part of *net.Resolver that finds a caller's names.
type nameResolver interface {
	LookupAddr(ctx context.Context, address string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var _ nameResolver = (*net.Resolver)(nil)

// callerNames finds the names of the machines that make provisioning callbacks.
type callerNames struct {
	resolver nameResolver
	slots    chan struct{}
}

func newCallerNames(resolver nameResolver) *callerNames {
	return &callerNames{resolver: resolver, slots: make(chan struct{}, maxResolvingCallbacks)}
}

// confirmed returns the names address resolves to that resolve back to it: anyone can give an address
// of their own the name of another machine. A lookup that fails or is late yields no name, and so does
// a call while maxResolvingCallbacks others resolve.
func (n *callerNames) confirmed(ctx context.Context, address netip.Addr) []string {
	select {
	case n.slots <- struct{}{}:
		defer func() { <-n.slots }()
	default:
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupDeadline)
	defer cancel()
	names, err := n.resolver.LookupAddr(ctx, address.String())
	if err != nil {
		return nil // most addresses have no name
	}
	var confirmed []string
	for _, name := range names[:min(len(names), maxCallerNames)] {
		addresses, err := n.resolver.LookupNetIP(ctx, "ip", name)
		if err == nil && slices.ContainsFunc(addresses, func(a netip.Addr) bool { return a.Unmap() == address.Unmap() }) {
			confirmed = append(confirmed, strings.TrimSuffix(name, "."))
		}
	}
	return confirmed
}
