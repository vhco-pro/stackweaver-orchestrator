// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
)

const (
	trustedProxiesEnv   = "TRUSTED_PROXIES"
	trustedProxyHopsEnv = "TRUSTED_PROXY_HOPS"

	// hopWarningInterval is the shortest time between two warnings about the proxy count.
	hopWarningInterval = time.Hour
)

// ClientAddressPolicy decides the address a request is attributed to: the one c.ClientIP() returns
// to the rate limiters, the provisioning callback, and the session, audit, launcher and registry
// records. The zero value trusts no proxy, so the address is the direct peer's.
//
// X-Forwarded-For counts only when the direct peer is in trusted. The address is then the entry
// the nearest hops proxies wrote, counted from the right; entries further left are never read.
// The settings assume that every address in trusted is a proxy that adds the address it received
// the request from to the right of the header, and that hops is their number. A range alone cannot
// tell a proxy from a client with an address in the same range, which is why the count decides and
// not the ranges. No other header is read: a proxy must send X-Forwarded-For.
type ClientAddressPolicy struct {
	trusted []netip.Prefix
	hops    int
	warned  *atomic.Int64 // unix time of the last proxy-count warning
	warn    func(format string, args ...any)
}

// ClientAddressPolicyFromEnv reads TRUSTED_PROXIES (comma-separated CIDRs or addresses; empty trusts
// no proxy) and TRUSTED_PROXY_HOPS (the number of proxies in front of the API; empty means 1).
func ClientAddressPolicyFromEnv() (ClientAddressPolicy, error) {
	return NewClientAddressPolicy(os.Getenv(trustedProxiesEnv), os.Getenv(trustedProxyHopsEnv))
}

// NewClientAddressPolicy parses the two settings. A proxy entry that is not a CIDR or an address, and
// a count that is not a whole number of 1 or more, are errors, so a typing mistake stops the API at
// startup instead of changing whom it trusts.
func NewClientAddressPolicy(trustedProxies, proxyHops string) (ClientAddressPolicy, error) {
	p := ClientAddressPolicy{hops: 1, warned: new(atomic.Int64), warn: logger.Warnf}
	if raw := strings.TrimSpace(proxyHops); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return ClientAddressPolicy{}, fmt.Errorf("%s is %q; it must be a whole number of 1 or more, the number of proxies in front of the API", trustedProxyHopsEnv, raw)
		}
		p.hops = n
	}
	for entry := range strings.SplitSeq(trustedProxies, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		prefix, err := parseProxyRange(entry)
		if err != nil {
			return ClientAddressPolicy{}, fmt.Errorf("%s entry %q is not a CIDR or an IP address", trustedProxiesEnv, entry)
		}
		p.trusted = append(p.trusted, prefix)
	}
	return p, nil
}

func parseProxyRange(entry string) (netip.Prefix, error) {
	if strings.Contains(entry, "/") {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return netip.Prefix{}, err
		}
		// An IPv4 range written in its IPv6-mapped form would never match an unmapped address.
		if prefix.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("IPv4-mapped range")
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// Middleware resolves the client address once and stores it as the request's remote address. It runs
// with gin's own proxy trust switched off (see newBaseRouter), so c.ClientIP() returns this address
// to every reader and none of them parses a forwarding header.
func (p ClientAddressPolicy) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if peer, err := netip.ParseAddrPort(c.Request.RemoteAddr); err == nil {
			if addr := p.resolve(peer.Addr(), c.Request.Header); addr != peer.Addr() {
				c.Request.RemoteAddr = netip.AddrPortFrom(addr, peer.Port()).String()
			}
		}
		c.Next()
	}
}

func (p ClientAddressPolicy) isTrusted(addr netip.Addr) bool {
	for _, prefix := range p.trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// resolve returns the address to attribute a request to, given its direct peer and its headers.
// Whenever the headers do not fit the configured proxies it returns the peer.
func (p ClientAddressPolicy) resolve(peer netip.Addr, header http.Header) netip.Addr {
	peer = peer.Unmap().WithZone("")
	if !p.isTrusted(peer) {
		return peer
	}
	lines := header.Values("X-Forwarded-For")
	if len(lines) == 0 {
		return peer
	}
	entries := strings.Split(strings.Join(lines, ","), ",")
	// Walk from the right. Each entry is taken as written by the proxy after it, which the settings
	// name as trusted. The walk stops at the configured count, or sooner at an address outside the
	// trusted ranges: a request that entered at a nearer proxy.
	for hop := 1; hop <= p.hops; hop++ {
		if hop > len(entries) {
			return peer
		}
		addr, ok := parseForwardedAddr(entries[len(entries)-hop])
		if !ok {
			return peer
		}
		if hop < p.hops && p.isTrusted(addr) {
			continue
		}
		if hop == p.hops && len(entries) > hop && p.isTrusted(addr) {
			p.warnProxyCount()
		}
		return addr
	}
	return peer
}

// warnProxyCount says, at most once per hopWarningInterval, that the resolved address is itself a
// trusted proxy while the header holds more entries: the sign of more proxies than the count. It
// names the setting and its value and nothing from the request.
func (p ClientAddressPolicy) warnProxyCount() {
	if p.warned == nil || p.warn == nil {
		return
	}
	now := time.Now().Unix()
	last := p.warned.Load()
	if last != 0 && now-last < int64(hopWarningInterval/time.Second) {
		return
	}
	if !p.warned.CompareAndSwap(last, now) {
		return
	}
	p.warn("Client addresses are being attributed to an address inside %s while X-Forwarded-For holds more entries. "+
		"If more than %d proxies stand in front of the API, set %s to their number; it is %d now. "+
		"Until then the clients behind the outer proxy share one address and one rate limit.",
		trustedProxiesEnv, p.hops, trustedProxyHopsEnv, p.hops)
}

// parseForwardedAddr reads one forwarded entry: an address, or an address with a port.
func parseForwardedAddr(entry string) (netip.Addr, bool) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(entry); err == nil {
		return addr.Unmap().WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(entry); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}
