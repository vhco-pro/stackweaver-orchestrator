// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

// --- Settings Proxy (A7) ---
// These proxy Zitadel's settings endpoints with a small TTL cache (A7-cache).
// Zitadel wraps settings responses in a container object (e.g., {"settings": {...}});
// we unwrap before caching so the cached payload is already in the shape the
// frontend expects - no repeated unwrap work on cache hits.
//
// Cache semantics:
//   - Per-path TTL from settingsTTL (login 15m, branding 1h, etc.)
//   - Cache key includes the safelisted query string (currently only
//     `ctx.orgId=<id>` is honored). Org-scoped reads exist because login
//     settings vary per-org when an org has its own policy override
//     (force-MFA / allow-register / domain-discovery overrides). Without
//     forwarding the org context, the SPA would see the instance default
//     even for users in orgs with stricter policies - silently bypassing
//     forceMfa / allow-register etc.
//   - If Zitadel 5xxs and a stale entry exists within staleWindow, serve stale
//     rather than propagate the outage to the SPA. The SPA is dead without
//     login settings, so stale here is strictly better than a 502.

// allowedSettingsQueryParams limits which incoming query params the settings
// proxy forwards to Zitadel. Anything outside this set is ignored - the
// alternative (forwarding everything) lets a hostile SPA tweak inject
// queries that change the cache key in ways we never tested.
var allowedSettingsQueryParams = map[string]struct{}{
	"ctx.orgId": {},
}

func (p *AuthProxy) settingsProxy(c *gin.Context, zitadelPath string, unwrapKey string) {
	// Filter the query string to the allowlist before building the upstream
	// path / cache key. Empty filtered query means cache-by-path (the common
	// case for instance-default reads); a present `ctx.orgId` makes the key
	// per-org so two orgs with different policies don't share a cache entry.
	filtered := url.Values{}
	for k, vs := range c.Request.URL.Query() {
		if _, ok := allowedSettingsQueryParams[k]; ok {
			for _, v := range vs {
				filtered.Add(k, v)
			}
		}
	}
	// Round 22 Finding 3: if the caller passes `ctx.orgId` matching
	// an issued decoy orgId, strip the param so the upstream call is
	// unscoped (instance-default) - same response shape an unknown
	// real org would produce post-fallback. Without this, the
	// per-org Zitadel response (404 or instance-default with a
	// different cached payload) is wire-distinguishable from a real
	// org's customized policy, recreating the F-sec-7 leak.
	if orgID := filtered.Get("ctx.orgId"); orgID != "" && p.isIssuedDecoyOrgID(orgID) {
		filtered.Del("ctx.orgId")
	}
	upstreamPath := zitadelPath
	cacheKey := zitadelPath
	if encoded := filtered.Encode(); encoded != "" {
		upstreamPath = zitadelPath + "?" + encoded
		cacheKey = upstreamPath
	}

	if cached, ok := p.settingsCache.get(cacheKey); ok {
		c.Data(http.StatusOK, "application/json", cached)
		return
	}

	// Round 25 Wave 8 (item 1 / F-chaos-2): wrap the cold-cache upstream
	// fetch in singleflight so 50 concurrent callers for the same key
	// share a single Zitadel call instead of stampeding. Each caller
	// gets the same result struct back and serves it independently.
	//
	// Round 26 Wave 9 (HIGH-2): the leader's upstream fetch uses a
	// DETACHED context (not the leader's request context). Without
	// detachment, the leader's client disconnecting mid-fetch would
	// poison every piggy-backing waiter via context.Canceled - turning
	// a single client misbehaviour into a fan-out outage. 30s timeout
	// is generous (settings calls typically <1s) but bounds the
	// in-flight goroutine if Zitadel hangs.
	type sfResult struct {
		payload    []byte
		rawBody    []byte // original body for non-200 / non-unwrap paths
		statusCode int
	}
	result, leader, sfErr := p.settingsCache.fetchOrShare(cacheKey, func() (any, error) {
		// Re-check the cache inside the singleflight: a leader might
		// just have populated it for a previous wave of waiters.
		if cached, ok := p.settingsCache.get(cacheKey); ok {
			return &sfResult{payload: cached, statusCode: http.StatusOK}, nil
		}
		fetchCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		respBody, statusCode, err := p.proxyJSON(fetchCtx, http.MethodGet, upstreamPath, nil)
		if err != nil {
			return nil, err
		}
		// Unwrap success responses before caching so hits and misses
		// return byte-identical payloads.
		if statusCode == http.StatusOK && unwrapKey != "" {
			payload := respBody
			var wrapper map[string]json.RawMessage
			if err := json.Unmarshal(respBody, &wrapper); err == nil {
				if inner, ok := wrapper[unwrapKey]; ok {
					payload = inner
				}
			}
			if ttl, ok := settingsTTL[zitadelPath]; ok {
				p.settingsCache.set(cacheKey, payload, ttl)
			}
			return &sfResult{payload: payload, statusCode: statusCode}, nil
		}
		// Non-200 or no-unwrap: pass through without caching.
		return &sfResult{rawBody: respBody, statusCode: statusCode}, nil
	})
	_ = leader

	if sfErr != nil {
		// Transport error / context cancel from upstream fetch.
		// Serve stale on Zitadel outage if we have something to serve.
		if stale, ok := p.settingsCache.stale(cacheKey); ok {
			logger.Warnf("settingsProxy: serving stale for %s (upstream err=%s)", zitadelPath, failure.Class(sfErr))
			c.Data(http.StatusOK, "application/json", stale)
			return
		}
		logger.Errorf("Failed to proxy settings from %s: %s", zitadelPath, failure.Class(sfErr))
		respondError(c, http.StatusBadGateway, "failed to fetch settings from identity provider")
		return
	}

	res, ok := result.(*sfResult)
	if !ok {
		// Defensive - singleflight returned something unexpected.
		respondError(c, http.StatusBadGateway, "failed to fetch settings from identity provider")
		return
	}

	if res.statusCode >= 500 {
		// Upstream returned 5xx. Serve stale on Zitadel outage if we have something to serve.
		if stale, ok := p.settingsCache.stale(cacheKey); ok {
			logger.Warnf("settingsProxy: serving stale for %s (upstream status=%d)", zitadelPath, res.statusCode)
			c.Data(http.StatusOK, "application/json", stale)
			return
		}
		c.Data(res.statusCode, "application/json", res.rawBody)
		return
	}

	if res.statusCode != http.StatusOK || unwrapKey == "" {
		c.Data(res.statusCode, "application/json", res.rawBody)
		return
	}

	c.Data(http.StatusOK, "application/json", res.payload)
}

// GetLoginSettings handles GET /auth/settings/login.
func (p *AuthProxy) GetLoginSettings(c *gin.Context) {
	p.settingsProxy(c, "/v2/settings/login", "settings")
}

// GetPasswordComplexity handles GET /auth/settings/password-complexity.
// Zitadel v4 exposes this at /v2/settings/password/complexity (not the
// camelCase path our earlier plan entry referenced).
func (p *AuthProxy) GetPasswordComplexity(c *gin.Context) {
	p.settingsProxy(c, "/v2/settings/password/complexity", "settings")
}

// GetBrandingSettings handles GET /auth/settings/branding.
func (p *AuthProxy) GetBrandingSettings(c *gin.Context) {
	p.settingsProxy(c, "/v2/settings/branding", "settings")
}

// GetPasswordExpiry handles GET /auth/settings/password-expiry.
func (p *AuthProxy) GetPasswordExpiry(c *gin.Context) {
	p.settingsProxy(c, "/v2/settings/password/expiry", "settings")
}

// GetLockoutSettings handles GET /auth/settings/lockout.
func (p *AuthProxy) GetLockoutSettings(c *gin.Context) {
	p.settingsProxy(c, "/v2/settings/lockout", "settings")
}

// GetLegalSettings handles GET /auth/settings/legal.
// Zitadel v4 path is /v2/settings/legal_support (not legalAndSupportSettings).
func (p *AuthProxy) GetLegalSettings(c *gin.Context) {
	p.settingsProxy(c, "/v2/settings/legal_support", "settings")
}

// GetSecuritySettings handles GET /auth/settings/security.
func (p *AuthProxy) GetSecuritySettings(c *gin.Context) {
	p.settingsProxy(c, "/v2/settings/security", "settings")
}

// --- Org discovery (A7.1, AC-36) ---

// lookupOrgByDomainTTL is how long a `(domain → result)` lookup is
// cached. Round 25 hardening (item 21 / R23-4 + R25b F5 + R25c H-4):
// the previous implementation hit Zitadel `/_search` on every probe,
// so an attacker scanning 10k domains burned 10k Zitadel queries.
// 60s is short enough that operator changes (allowDomainDiscovery
// flips, new orgs, primary-domain changes) propagate quickly, and
// long enough to amortise repeated probes for the same domain to one
// upstream call per minute.
const lookupOrgByDomainTTL = 60 * time.Second

// orgAllowsDomainDiscovery fetches the matched org's login policy and
// returns true iff `allowDomainDiscovery` is set. Round 25 hardening
// (item 21 / R23-4): the previous implementation didn't check this
// flag, so an unauthenticated caller could enumerate domain → org
// mappings even for orgs that explicitly opted out.
//
// Fail-closed semantics: any upstream error / unparseable response /
// missing flag returns false. The caller treats "false" as "no match"
// (mirror the empty-result branch) so the response is shape-identical
// for "domain doesn't exist" and "domain exists but org opted out" -
// no existence oracle.
func (p *AuthProxy) orgAllowsDomainDiscovery(ctx context.Context, orgID string) bool {
	if orgID == "" {
		return false
	}
	fields, err := p.loginSettings(ctx, orgID)
	return err == nil && fields.AllowDomainDiscovery
}

// LookupOrgByDomain handles GET /auth/orgs/by-domain?domain=<domain>.
// Supports the allowDomainDiscovery login flow: the SPA extracts the domain
// from a login name like user@example.com and asks which org (if any) that
// domain maps to, so subsequent auth can scope to that org. Returns the
// org's id + name + primaryDomain, nothing else; intentionally does NOT
// expose member lists, settings, or other per-org metadata to unauthenticated
// callers.
//
// Round 25 hardening (item 21): two fixes here.
//
//  1. Per-org `allowDomainDiscovery` enforcement (closes R23-4 + R25b F5):
//     orgs that have explicitly opted out of domain discovery are filtered
//     from the response. From the caller's perspective the response is
//     identical to "no match" (`{"result": []}`) so the gap can't be used
//     as an existence oracle.
//
//  2. TTL cache (closes R25c H-4): the (domain → filtered-response) tuple
//     is cached for `lookupOrgByDomainTTL` (60s) in the LRU-bounded
//     `settingsCache`. An attacker probing 10k domains issues at most 10k
//     Zitadel queries (one per unique domain), and 10k probes for one
//     domain issues exactly one. Empty results are cached too so the
//     negative-result path is also amortised.
func (p *AuthProxy) LookupOrgByDomain(c *gin.Context) {
	domain := strings.TrimSpace(c.Query("domain"))
	if domain == "" {
		respondError(c, http.StatusBadRequest, "domain query parameter is required")
		return
	}

	// Zitadel domain values are lowercase; normalise so the exact-match query
	// returns the same result regardless of how the user typed their email.
	domain = strings.ToLower(domain)

	cacheKey := "orgbydomain:" + domain
	if cached, ok := p.settingsCache.get(cacheKey); ok {
		c.Data(http.StatusOK, "application/json", cached)
		return
	}

	body := map[string]any{
		"queries": []map[string]any{
			{"domainQuery": map[string]any{
				"domain": domain,
				"method": "TEXT_QUERY_METHOD_EQUALS",
			}},
		},
	}
	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, "/v2/organizations/_search", body)
	if err != nil {
		logger.Errorf("Failed to look up org by domain: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to look up organisation")
		return
	}
	if statusCode != http.StatusOK {
		c.Data(statusCode, "application/json", respBody)
		return
	}

	// Strip the response down to just id/name/primaryDomain so we never leak
	// fields Zitadel might add later (sequence numbers, resource owners, etc.)
	// to the unauthenticated caller.
	var parsed struct {
		Result []struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			PrimaryDomain string `json:"primaryDomain"`
			State         string `json:"state"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		logger.Warnf("LookupOrgByDomain: unable to parse Zitadel response: %s", failure.Class(err))
		// Fail-soft: empty result + cached so a malformed-response
		// blip doesn't cause an amplifier on retry. Static byte
		// literal avoids a Marshal call that would need error
		// handling for an infallible empty-array case.
		empty := []byte(`{"result":[]}`)
		p.settingsCache.set(cacheKey, empty, lookupOrgByDomainTTL)
		c.Data(http.StatusOK, "application/json", empty)
		return
	}

	out := make([]map[string]string, 0, len(parsed.Result))
	for _, org := range parsed.Result {
		if org.State != "ORGANIZATION_STATE_ACTIVE" {
			continue
		}
		// R23-4 + R25b F5: respect the per-org `allowDomainDiscovery`
		// flag. Filter out orgs that have opted out so the unauth caller
		// can't enumerate domain → org mappings against the operator's
		// explicit policy.
		if !p.orgAllowsDomainDiscovery(c.Request.Context(), org.ID) {
			continue
		}
		out = append(out, map[string]string{
			"id":            org.ID,
			"name":          org.Name,
			"primaryDomain": org.PrimaryDomain,
		})
	}

	// Cache the filtered response so subsequent probes for the same
	// domain hit the cache. Empty results are also cached - the whole
	// point of the negative-result amortisation.
	respBytes, err := json.Marshal(ResultPassthroughResponse{Result: out})
	if err != nil {
		// Marshal failure on a fully-typed map should never happen.
		// Fall through to direct response without caching.
		c.JSON(http.StatusOK, ResultPassthroughResponse{Result: out})
		return
	}
	p.settingsCache.set(cacheKey, respBytes, lookupOrgByDomainTTL)
	c.Data(http.StatusOK, "application/json", respBytes)
}
