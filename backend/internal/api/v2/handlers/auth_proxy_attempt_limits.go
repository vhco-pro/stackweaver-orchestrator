// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// Attempt limits for the secrets a caller can try values of through the login proxy: a password,
// a one-time code, a recovery code, a reset code. Every such try claims an attempt of the user it
// is made against before Zitadel sees it (LoginNameLimiter), and the claim is settled by
// Zitadel's answer: a try it accepts with a 200 clears the count, a rejected one keeps its
// attempt, and an outage gives it back.
//
// The count is kept per user and per kind of secret. A verified password therefore does not give
// back the attempts at a code, so knowing the password buys no extra guesses at the second
// factor. A request that carries several checks claims an attempt of each kind. Only a request
// in which Zitadel verifies the secret may clear its count, which is why the proxy forwards a
// check only under a name Zitadel reads and with its secret present.
//
// Any rejection keeps the attempt, whatever Zitadel's reason. Telling a wrong secret from another
// rejection would need a list of Zitadel's error identifiers, and a list that misses one lets
// that rejection be retried without limit. The cost is that a malformed request counts too. It
// lets nobody lock a user who could not already: anyone who knows a login name can spend that
// user's attempts with wrong passwords.

// The session checks Zitadel reads, by each spelling it accepts (the JSON name and the proto
// name), and the kind each is counted as. A check under any other name is refused before
// Zitadel: a name Zitadel does not read is a check it does not make, and its 200 would clear a
// count without anything having been verified.
var sessionCheckNames = map[string]string{
	"user":          sessionCheckUser,
	"password":      sessionCheckPassword,
	"webAuthN":      sessionCheckWebAuthN,
	"web_auth_n":    sessionCheckWebAuthN,
	"idpIntent":     sessionCheckIntent,
	"idp_intent":    sessionCheckIntent,
	"totp":          "totp",
	"otpSms":        "otp_sms",
	"otp_sms":       "otp_sms",
	"otpEmail":      "otp_email",
	"otp_email":     "otp_email",
	"recoveryCode":  "recovery_code",
	"recovery_code": "recovery_code",
}

// A check whose proof cannot be found by trying values is not limited: a WebAuthn assertion
// signs a challenge Zitadel issued, and an identity provider intent is a single-use random
// token. Every other check is a guess at a secret, held in the field named here.
const (
	sessionCheckUser     = "user"
	sessionCheckPassword = "password"
	sessionCheckWebAuthN = "web_auth_n"
	sessionCheckIntent   = "idp_intent"
)

var guessableCheckSecret = map[string]string{
	sessionCheckPassword: "password",
	"totp":               "code",
	"otp_sms":            "code",
	"otp_email":          "code",
	"recovery_code":      "code",
}

// sessionCheckKinds returns the kinds of check a session body carries, sorted. ok is false for
// a body the proxy does not forward: a check under a name Zitadel does not read, or a guessable
// check that does not carry its secret as a non-empty string. Zitadel treats a null or empty
// check as no check, so forwarding one would let a request that verified nothing be answered
// 200 and clear the count of the kind it names.
func sessionCheckKinds(reqBody map[string]any) (kinds []string, ok bool) {
	checks, _ := reqBody["checks"].(map[string]any)
	for name, value := range checks {
		kind, known := sessionCheckNames[name]
		if !known {
			return nil, false
		}
		if field, guessable := guessableCheckSecret[kind]; guessable {
			check, _ := value.(map[string]any)
			if secret, _ := check[field].(string); secret == "" {
				return nil, false
			}
		}
		if !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	slices.Sort(kinds)
	return kinds, true
}

// guessableChecks returns the kinds among a session body's checks that a caller can try values
// of.
func guessableChecks(kinds []string) []string {
	return slices.DeleteFunc(slices.Clone(kinds), func(kind string) bool {
		_, guessable := guessableCheckSecret[kind]
		return !guessable
	})
}

// attempt is one claim on the limiter: the kind of secret tried and the key it is counted under.
type attempt struct {
	kind string
	key  string
}

// newAttempt names the attempt at one kind of secret of one subject. The kind always leads the
// key, so a subject taken from a request, such as the user id in a URL, cannot spell the key
// of another kind or of another subject.
func newAttempt(kind, subject string) attempt {
	return attempt{kind: kind, key: kind + ":" + subject}
}

// claimAttempts claims every attempt, or none: when one is at its limit the claims already made
// are given back and it reports false.
func (p *AuthProxy) claimAttempts(attempts []attempt) bool {
	for i, a := range attempts {
		if !p.LoginNameLimiter.BeginAttempt(a.key) {
			for _, claimed := range attempts[:i] {
				p.LoginNameLimiter.RollbackAttempt(claimed.key)
			}
			// One line per refusal, so an operator reading the API log sees a user being tried.
			logger.Warnf("event=loginname_lockout_denied key=%q reason=too_many_failed_%s_attempts", a.key, a.kind)
			return false
		}
	}
	return true
}

// settleAttempts settles claimed attempts by Zitadel's answer. failed is a transport error,
// which like a 5xx is no verdict on the secret.
func (p *AuthProxy) settleAttempts(attempts []attempt, statusCode int, failed bool) {
	for _, a := range attempts {
		switch {
		case failed || statusCode >= http.StatusInternalServerError:
			p.LoginNameLimiter.RollbackAttempt(a.key)
		case statusCode == http.StatusOK:
			p.LoginNameLimiter.Reset(a.key)
		}
	}
}

func tooManyAttempts(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusTooManyRequests, http.StatusText(http.StatusTooManyRequests), "too many failed attempts - try again later")
}

// sessionAttempts returns the attempts the guessable checks in an update of entry's session
// claim. ok is false when the session has no user to count against; the update is then not
// forwarded.
//
// A real session counts against its user id, which the cookie holds or Zitadel is asked for. A
// decoy session counts against the user id its GetSession answer reports, derived from the
// login name it was made for, which is stored lowercased so that every casing of a name shares
// one count. That is the id a caller would send to the password routes, so a decoy's sign-in
// and password change share a count exactly as a real user's do. A decoy never reaches Zitadel,
// and it runs into the limit after as many tries as a real user does.
func (p *AuthProxy) sessionAttempts(c *gin.Context, entry *sessionEntry, kinds []string) (attempts []attempt, ok bool) {
	if len(kinds) == 0 {
		return nil, true
	}
	var subject string
	switch {
	case entry.Decoy && entry.LoginName != "":
		subject = deriveDecoySnowflake(p.decoySecret, "user:"+entry.LoginName)
	case entry.Decoy:
		// A decoy whose login name was not kept is answered without Zitadel and without a count.
		return nil, true
	case entry.UserID != "":
		subject = entry.UserID
	default:
		subject = p.fetchSessionUserID(c.Request.Context(), entry.ID)
	}
	if subject == "" {
		return nil, false
	}
	attempts = make([]attempt, 0, len(kinds))
	for _, kind := range kinds {
		attempts = append(attempts, newAttempt(kind, subject))
	}
	return attempts, true
}
