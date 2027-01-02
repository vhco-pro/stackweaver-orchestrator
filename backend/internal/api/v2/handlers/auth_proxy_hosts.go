// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// trustedHost is one allowlist entry: a lowercased host, the port the entry named
// (empty when it named none) and the default port of its scheme (80 for http, 443
// for https, empty for a bare host whose scheme is unknown).
type trustedHost struct {
	host        string
	port        string
	defaultPort string
}

// parseTrustedHost reads an allowlist entry, a URL (scheme://host[:port]/…) or a
// bare host[:port], and reports whether its authority is valid.
func parseTrustedHost(raw string) (trustedHost, bool) {
	raw = strings.TrimSpace(raw)
	authority, scheme := raw, ""
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return trustedHost{}, false
		}
		authority, scheme = u.Host, strings.ToLower(u.Scheme)
	}
	host, port, ok := parseAuthority(authority)
	if !ok {
		return trustedHost{}, false
	}
	t := trustedHost{host: host, port: port}
	switch scheme {
	case "http":
		t.defaultPort = "80"
	case "https":
		t.defaultPort = "443"
	}
	return t, true
}

// matches reports whether a validated host and port may be advertised under this
// entry. An entry with a port matches only that port. An entry without one matches
// no port or its scheme's default port, and a bare entry, whose scheme is unknown,
// matches 80 and 443, the default ports of the two schemes public URLs use.
func (t trustedHost) matches(host, port string) bool {
	if host != t.host {
		return false
	}
	switch {
	case t.port != "":
		return port == t.port
	case port == "":
		return true
	case t.defaultPort != "":
		return port == t.defaultPort
	default:
		return port == "80" || port == "443"
	}
}

// authority is the entry as a host[:port] value for a public URL, keeping the
// port the entry named.
func (t trustedHost) authority() string {
	return joinAuthority(t.host, t.port)
}

// parseAuthority splits a Host-header style value into a lowercased host and an
// optional port, and reports whether the value is a plain authority: a DNS name or
// IP literal, optionally followed by a numeric port in 1-65535. Anything else is
// rejected, including userinfo, paths, queries and fragments (AUD-113). A bare
// net.SplitHostPort is not enough on its own: it splits on the last colon without
// validating either side, so `localhost:1@evil.attacker.com` came back as host
// `localhost`, passed the allowlist, and the raw value was then written into the
// discovery doc, where a URL parser reads `evil.attacker.com` as the host.
func parseAuthority(v string) (host, port string, ok bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return "", "", false
	}
	switch {
	case strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]"):
		host = v[1 : len(v)-1] // bracketed IPv6 literal, no port
	case strings.HasPrefix(v, "[") || strings.Count(v, ":") == 1:
		var err error
		if host, port, err = net.SplitHostPort(v); err != nil {
			return "", "", false
		}
		if !validPort(port) {
			return "", "", false
		}
	case strings.Contains(v, ":"):
		host = v // bare IPv6 literal, validated below
	default:
		host = v
	}
	if strings.HasPrefix(v, "[") && !strings.Contains(host, ":") {
		return "", "", false // brackets are only for IPv6 literals
	}
	if strings.Contains(host, ":") {
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return "", "", false
		}
		return host, port, true
	}
	if !validHostname(host) {
		return "", "", false
	}
	return host, port, true
}

// validPort reports whether p is a decimal port number in 1-65535.
func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

// validHostname reports whether h is a dot-separated DNS name (or IPv4 literal)
// made only of letters, digits, hyphens and underscores (the last for Docker
// service names), with no empty label.
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

// canonicalHost returns v rebuilt from its validated parts (lowercased host,
// IPv6 bracketed, port kept), or "" when v is not a plain authority. Only this
// rebuilt value may be written into a public URL, never the raw header.
func canonicalHost(v string) string {
	host, port, ok := parseAuthority(v)
	if !ok {
		return ""
	}
	return joinAuthority(host, port)
}

// joinAuthority rebuilds host[:port] from validated parts, bracketing an IPv6
// literal.
func joinAuthority(host, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// isTrustedHost reports whether a host[:port] value may be advertised in a public
// URL. With no configured allowlist (dev / same-origin) every host is trusted,
// preserving the legacy behavior; once any public URL is configured (production),
// only a configured authority passes, port included (AUD-113/AUD-071). A malformed
// value never matches.
func (p *AuthProxy) isTrustedHost(value string) bool {
	if len(p.trustedHosts) == 0 {
		return true
	}
	host, port, ok := parseAuthority(value)
	if !ok {
		return false
	}
	for _, t := range p.trustedHosts {
		if t.matches(host, port) {
			return true
		}
	}
	return false
}

// getPublicHost resolves the browser-visible host for building callback URLs (per D4).
// Priority: x-zitadel-public-host → x-zitadel-forward-host → x-forwarded-host → host header.
// AUD-113/AUD-071: a forwarding-header (or Host) value is only honored when it is on the
// configured trusted-host allowlist, port included - otherwise it is a forgeable input and we
// fall back to the configured canonical authority (p.trustedHosts[0], with its port) so a
// direct attacker request cannot steer the discovery doc / IdP redirect URLs to an
// attacker-controlled host or port. The value returned is always rebuilt by canonicalHost
// from its validated parts, never the raw header, so a value that merely normalizes to a
// trusted host cannot smuggle anything else into the URL.
func (p *AuthProxy) getPublicHost(c *gin.Context) string {
	for _, header := range []string{
		"X-Zitadel-Public-Host",
		"X-Zitadel-Forward-Host",
		"X-Forwarded-Host",
	} {
		if v := canonicalHost(c.GetHeader(header)); v != "" && p.isTrustedHost(v) {
			return v
		}
	}
	if v := canonicalHost(c.Request.Host); v != "" && p.isTrustedHost(v) {
		return v
	}
	// Nothing presented a valid trusted host - return the configured canonical
	// host rather than an attacker-controlled one.
	if len(p.trustedHosts) > 0 {
		return p.trustedHosts[0].authority()
	}
	// Unconfigured dev with a missing or malformed Host: an empty host is better
	// than echoing an unvalidated value into a URL.
	return ""
}

// forwardedScheme returns the leftmost X-Forwarded-Proto value when it is http or
// https, and "" otherwise. The header used to be concatenated verbatim in front
// of "://", so a forged value such as `https://evil.attacker.com/#` rewrote the
// whole origin of the discovery doc even with a trusted host (AUD-113).
func forwardedScheme(c *gin.Context) string {
	first, _, _ := strings.Cut(c.GetHeader("X-Forwarded-Proto"), ",")
	switch scheme := strings.ToLower(strings.TrimSpace(first)); scheme {
	case "http", "https":
		return scheme
	default:
		return ""
	}
}

// getPublicBaseURL returns the scheme+host for the current request.
//
// Scheme priority:
//  1. X-Forwarded-Proto header (set by reverse proxies / Cloudflare Tunnel).
//     The api typically runs behind TLS termination so Request.TLS is nil
//     even when the browser-visible URL is https - without honouring this
//     header first the discovery doc / IdP successUrl land on the wrong
//     scheme and the SPA redirect chain breaks.
//  2. Direct TLS on the request (TLS == nil → http, else https).
//
// A header value other than http or https is ignored (falls through to 2).
func (p *AuthProxy) getPublicBaseURL(c *gin.Context) string {
	if proto := forwardedScheme(c); proto != "" {
		return proto + "://" + p.getPublicHost(c)
	}
	scheme := "https"
	if c.Request.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + p.getPublicHost(c)
}

// getFrontendBaseURL returns the SPA's public base URL for IdP redirect
// construction. Prefers the configured PublicFrontendURL (split-domain
// deployments where api and SPA differ); falls back to the api's own
// publicBaseURL when unset (same-origin deployments).
func (p *AuthProxy) getFrontendBaseURL(c *gin.Context) string {
	if u := strings.TrimRight(p.config.PublicFrontendURL, "/"); u != "" {
		return u
	}
	return p.getPublicBaseURL(c)
}
