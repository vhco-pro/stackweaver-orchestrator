// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

// --- Session cookie management (D6) ---

// sessionCookieDomain is authenticated with every sign-in cookie, so that nothing else sealed under
// the same key opens as one.
const sessionCookieDomain = "stackweaver-session-cookie-v2"

// sessionCookieContentBytes is how long the content is before it is sealed. Shorter content is padded
// to it, so that every cookie is SessionCookieMaxBytes long once the nonce and the tag are added and
// the result is base64url encoded.
const sessionCookieContentBytes = SessionCookieMaxBytes/4*3 - gcmNonceBytes - gcmTagBytes

const (
	gcmNonceBytes = 12
	gcmTagBytes   = 16
)

// sessionCookieAEAD returns the cipher of the sign-in cookie for one of the cookie keys. Those keys
// also sign other values, so the cipher has a key of its own derived from them.
func sessionCookieAEAD(cookieKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(deriveProxyKey(cookieKey, sessionCookieSealLabel))
	if err != nil {
		return nil, failure.Wrap("creating the cookie cipher", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, failure.Wrap("creating the cookie seal", err)
	}
	return aead, nil
}

// sealSessionCookie encrypts the JSON content of the sign-in cookie with the active key. It returns
// "" when there is no key to seal with.
func (p *AuthProxy) sealSessionCookie(content []byte) string {
	active, _ := p.sessionCookieKeys()
	if len(active) == 0 {
		return ""
	}
	aead, err := sessionCookieAEAD(active)
	if err != nil {
		logger.Errorf("auth proxy: sealing the sign-in cookie: %s", failure.Class(err))
		return ""
	}
	// JSON ignores the spaces behind a value, so the padding needs no length beside it.
	padding := bytes.Repeat([]byte{' '}, max(0, sessionCookieContentBytes-len(content)))
	sealed := aead.Seal(nil, nil, slices.Concat(content, padding), []byte(sessionCookieDomain)) //nolint:gosec // G407: this AEAD takes no nonce, it makes a random one itself
	return base64.RawURLEncoding.EncodeToString(sealed)
}

// openSessionCookie returns the JSON content of a sign-in cookie sealed with the active key or, while
// that one still counts, the previous key. The caller treats false as "no cookie", never as an error
// to answer, so a changed or outdated cookie makes the person sign in again.
func (p *AuthProxy) openSessionCookie(value string) ([]byte, bool) {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, false
	}
	active, previous := p.sessionCookieKeys()
	if len(active) == 0 {
		return nil, false
	}
	for _, key := range [][]byte{active, previous} {
		if len(key) == 0 {
			continue
		}
		aead, err := sessionCookieAEAD(key)
		if err != nil {
			continue
		}
		if content, err := aead.Open(nil, nil, sealed, []byte(sessionCookieDomain)); err == nil {
			return bytes.TrimRight(content, " "), true
		}
	}
	return nil, false
}

// readSessionCookie reads the session entries from the sign-in cookie. A cookie that does not open
// counts as no cookie.
func (p *AuthProxy) readSessionCookie(c *gin.Context) []sessionEntry {
	cookieVal, err := c.Cookie(SessionCookieName)
	if err != nil || cookieVal == "" {
		return nil
	}

	payload, ok := p.openSessionCookie(cookieVal)
	if !ok {
		logger.Debugf("the sign-in cookie does not open - treating as absent")
		return nil
	}

	var entries []sessionEntry
	if err := json.Unmarshal(payload, &entries); err != nil {
		logger.Warnf("Failed to parse sessions cookie: %s", failure.Class(err))
		return nil
	}
	return entries
}

// writeSessionCookie writes the session entries to the encrypted sign-in cookie. When they do not fit,
// the oldest go first. Only a single entry too long for the cookie makes it longer than
// SessionCookieMaxBytes.
func (p *AuthProxy) writeSessionCookie(c *gin.Context, entries []sessionEntry) {
	data, err := json.Marshal(entries)
	for err == nil && len(data) > sessionCookieContentBytes && len(entries) > 1 {
		entries = entries[1:]
		data, err = json.Marshal(entries)
	}
	if err != nil {
		logger.Warnf("Failed to marshal sessions cookie: %s", failure.Class(err))
		return
	}
	sealed := p.sealSessionCookie(data)
	if sealed == "" {
		return
	}

	maxAge := 0 // session-only (DR-7)
	// Secure tracks the browser-visible scheme, not just GIN_MODE. Gating it
	// on IsProduction alone shipped a Secure-less session cookie over TLS on
	// every https deployment that isn't running GIN_MODE=release - the
	// tunnelled dev stack, and any self-host that leaves GIN_MODE unset - so
	// the cookie rode along on plain-http requests to the same host, where a
	// network attacker who can force one (an injected http subresource, ARP
	// or DNS spoofing on a shared network) reads the Zitadel session tokens
	// in cleartext. IsProduction stays as a floor so a production deploy is
	// Secure even if the proxy hop drops the header.
	secure := p.config.IsProduction || requestIsHTTPS(c)
	sameSite := http.SameSiteLaxMode

	c.SetSameSite(sameSite)
	c.SetCookie(SessionCookieName, sealed, maxAge, "/auth", "", secure, true)
}

// requestIsHTTPS reports whether the browser-visible request arrived over
// TLS, using the same scheme priority as getPublicBaseURL: the
// X-Forwarded-Proto hop first (the api normally sits behind TLS
// termination, so Request.TLS is nil even when the browser is on https),
// then direct TLS. A chain of proxies appends to the header, and the
// leftmost value is the original client scheme.
//
// Trusting a client-settable header is safe in this direction: the only
// thing a forged X-Forwarded-Proto: https buys an attacker is a Secure
// flag on their own cookie, which withholds it from their own plain-http
// requests. There is no value to gain by turning hardening on.
func requestIsHTTPS(c *gin.Context) bool {
	if proto := c.GetHeader("X-Forwarded-Proto"); proto != "" {
		first, _, _ := strings.Cut(proto, ",")
		return strings.EqualFold(strings.TrimSpace(first), "https")
	}
	return c.Request.TLS != nil
}

// clearSessionEntry removes a specific session entry from the cookie by session ID.
func (p *AuthProxy) clearSessionEntry(c *gin.Context, sessionID string) {
	entries := p.readSessionCookie(c)
	filtered := make([]sessionEntry, 0, len(entries))
	for _, e := range entries {
		if e.ID != sessionID {
			filtered = append(filtered, e)
		}
	}
	p.writeSessionCookie(c, filtered)
}

// upsertSessionEntry adds or updates a session entry in the cookie.
func (p *AuthProxy) upsertSessionEntry(c *gin.Context, entry sessionEntry) {
	entries := p.readSessionCookie(c)
	found := false
	for i, e := range entries {
		if e.ID == entry.ID {
			entries[i] = entry
			found = true
			break
		}
	}
	if !found {
		entries = append(entries, entry)
	}
	p.writeSessionCookie(c, entries)
}

// findSessionEntry finds a session entry by session ID.
func (p *AuthProxy) findSessionEntry(c *gin.Context, sessionID string) *sessionEntry {
	for _, e := range p.readSessionCookie(c) {
		if e.ID == sessionID {
			return &e
		}
	}
	return nil
}

// requireOwningSession is middleware that validates the caller owns the session referenced in the URL.
// Used on user-scoped endpoints per DR-4.
func (p *AuthProxy) requireOwningSession(c *gin.Context, sessionID string) bool {
	entry := p.findSessionEntry(c, sessionID)
	if entry == nil {
		respondError(c, http.StatusForbidden, "no valid session for this resource")
		return false
	}
	return true
}

// storeSessionFromResponse stores the session token of a Zitadel session API response in the
// session cookie. sessionID is the session an update was for, and "" for a create, whose answer
// names the new one.
//
// On create, the userId binding is fetched via a follow-up `getSession`
// call (Zitadel's createSession response carries only id+token, no user
// factor - and the binding is what userScopedProxy uses for DR-4). On
// update, we preserve any existing UserID rather than overwriting; an
// updateSession call doesn't change the bound user, only adds factors.
//
// It also applies the sign-in's provider answer, after that follow-up read: the read has no budget of
// its own, so after a slow team sync it would run past the cutoff.
func (p *AuthProxy) storeSessionFromResponse(c *gin.Context, sessionID string, respBody json.RawMessage, teamSync *intentSync) {
	var resp struct {
		SessionID    string `json:"sessionId"`
		SessionToken string `json:"sessionToken"`
	}
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return
	}
	if sessionID != "" {
		resp.SessionID = sessionID
	}
	if resp.SessionID == "" || resp.SessionToken == "" {
		return
	}

	// Preserve the UserID on update (find by id in the existing cookie).
	// On a fresh create the entry doesn't exist yet, so we'll fetch the
	// binding below.
	entry := sessionEntry{
		ID:    resp.SessionID,
		Token: resp.SessionToken,
	}

	// F-sec-7: decoy sessions are stored directly by CreateSession's
	// fake-path (it sets Decoy=true on the entry). On a real
	// updateSession the existing cookie entry might be a decoy that
	// somehow round-tripped - preserve the flag and skip the
	// fetchSessionUserID call (the id is fake; the lookup would 404).
	if existing := p.findSessionEntry(c, resp.SessionID); existing != nil && existing.Decoy {
		entry.Decoy = true
		p.upsertSessionEntry(c, entry)
		return
	}

	if existing := p.findSessionEntry(c, resp.SessionID); existing != nil && existing.UserID != "" {
		entry.UserID = existing.UserID
	} else {
		// New session - fetch binding. Failures here MUST NOT silently
		// drop the entry: without a UserID, the cookie still works for
		// non-user-scoped endpoints (sessions/search, finalize, etc.),
		// and the next `userScopedProxy` call will refuse the request
		// rather than open a cross-user hole.
		if uid := p.fetchSessionUserID(c.Request.Context(), resp.SessionID); uid != "" {
			entry.UserID = uid
		}
	}

	// Before the answer is written: the browser cannot finish signing in until it has it.
	entry.GroupsKey = teamSync.finish(c, resp.SessionID)
	// The entry that an earlier check of this sign-in left waits until the sign-in ends.
	if existing := p.findSessionEntry(c, resp.SessionID); existing != nil && entry.GroupsKey == "" {
		entry.GroupsKey = existing.GroupsKey
	}

	p.upsertSessionEntry(c, entry)
}
