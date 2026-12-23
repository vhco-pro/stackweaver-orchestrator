// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

// methodChangeLock holds a user's sign-in methods for one change at a time, across every API
// replica. ok is false when another change holds them; TryLock does not wait for it.
type methodChangeLock interface {
	TryLock(ctx context.Context, userID string) (release func(), ok bool, err error)
}

// changeMethods runs one change to how userID signs in, a call to zitadelPath that change checks,
// makes and answers. A session's right to make a change depends on what the user has enrolled, so
// the check and the change run under the user's lock, and the lock is kept until Zitadel lists
// what the change added: its reads catch up with its writes only later. A change that finds the
// lock taken is refused, and none runs when the lock cannot be asked for.
func (p *AuthProxy) changeMethods(c *gin.Context, userID, zitadelPath string, change func()) {
	if p.config.MethodChanges == nil {
		logger.Error("auth proxy: no lock is configured for changes to sign-in methods; refusing the change")
		respondError(c, http.StatusServiceUnavailable, "sign-in methods cannot be changed right now - try again")
		return
	}
	release, ok, err := p.config.MethodChanges.TryLock(c.Request.Context(), userID)
	if err != nil {
		logger.Errorf("auth proxy: locking the sign-in methods of user %s: %s", userID, failure.Class(err))
		respondError(c, http.StatusServiceUnavailable, "sign-in methods cannot be changed right now - try again")
		return
	}
	if !ok {
		respondError(c, http.StatusConflict, "another change to how you sign in is in progress - try again")
		return
	}
	defer release()

	// A browser that goes away does not undo a change Zitadel already received, so from here on it
	// does not end the change or release the lock early either.
	ctx := context.WithoutCancel(c.Request.Context())
	c.Request = c.Request.WithContext(ctx)

	change()
	if c.Writer.Status() == http.StatusOK && !startsEnrollment(zitadelPath) {
		p.waitForStrongMethod(ctx, userID)
	}
}

// startsEnrollment reports whether zitadelPath only begins an enrollment, which adds nothing the
// user can sign in with until a second call verifies it.
func startsEnrollment(zitadelPath string) bool {
	return strings.HasSuffix(zitadelPath, "/totp") || strings.HasSuffix(zitadelPath, "/passkeys") || strings.HasSuffix(zitadelPath, "/u2f")
}

// waitForStrongMethod blocks until Zitadel lists a second factor or a passkey for the user, or the
// timeout passes. For a user who already had one that is the first read.
func (p *AuthProxy) waitForStrongMethod(ctx context.Context, userID string) {
	ctx, cancel := context.WithTimeout(ctx, p.userReadyTimeout)
	defer cancel()

	delay := 50 * time.Millisecond
	for {
		if methods, ok := p.authenticationMethods(ctx, userID); ok && (hasSecondFactor(methods) || methods[passkeyMethod]) {
			return
		}
		select {
		case <-ctx.Done():
			p.warnf("auth proxy: Zitadel does not list the new sign-in method of user %s yet", userID)
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, 400*time.Millisecond)
	}
}
