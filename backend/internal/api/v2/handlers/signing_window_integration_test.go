// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/logtoken"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestSigningWindowUsesOnlyPreviouslyActiveKey(t *testing.T) {
	db, _ := schematest.StartupDatabase(t)
	old := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	next := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	neverActive := []byte("cccccccccccccccccccccccccccccccc")
	ring, err := crypto.NewKeyring(old, next, neverActive)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring}); err != nil {
		t.Fatal(err)
	}
	keys := repository.EncryptionSigningKeys(db, ring)
	entry := storedAuthCode{Code: "code", ExpiresAt: time.Now().Add(time.Minute).Unix()}
	cred := logtoken.Credential{APIKeyID: uuid.New()}
	cookiePayload := []byte(`[{"id":"session"}]`)
	type tokens struct{ log, state, artifact, login, session, verification string }
	issue := func(raw []byte, keys crypto.SigningKeys) tokens {
		t.Helper()
		logtoken.SetSigningKeys(keys)
		SetOAuthStateSigningKeys(keys)
		SetArtifactTokenSigningKeys(keys)
		proxy := NewAuthProxy(AuthProxyConfig{EncryptionKey: raw, SigningKeys: keys})
		login, err := sealLoginCode(deriveSigningKeys(keys, loginCodeKeyLabel, nil), entry)
		if err != nil {
			t.Fatal(err)
		}
		return tokens{
			log: logtoken.Mint("run", cred), state: mintOAuthState(stateGitHubAppInstall, "payload"),
			artifact: mintArtifactToken("scope"), login: login,
			session:      proxy.signSessionCookie(cookiePayload) + "." + string(cookiePayload),
			verification: proxy.verificationCheckValue("user", time.Now().Add(time.Minute)),
		}
	}
	t.Cleanup(func() {
		logtoken.SetSecret(nil)
		SetOAuthStateSecret(nil)
		SetArtifactTokenSecret(nil)
	})
	previous := issue(old, keys)
	foreign := issue(neverActive, crypto.FixedSigningKey(neverActive))
	setPromotion := func(elapsed time.Duration) {
		t.Helper()
		promoted := time.Now().Add(-elapsed)
		if err := db.Exec("UPDATE encryption_keys SET active = false WHERE active").Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Model(&models.EncryptionKey{}).Where("key_id = ?", crypto.KeyID(old)).
			Update("promoted_at", promoted.Add(-time.Hour)).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Model(&models.EncryptionKey{}).Where("key_id = ?", crypto.KeyID(next)).
			Updates(map[string]any{"active": true, "promoted_at": promoted}).Error; err != nil {
			t.Fatal(err)
		}
	}
	setPromotion(59 * time.Minute)
	current := issue(next, keys)
	proxy := NewAuthProxy(AuthProxyConfig{EncryptionKey: next, SigningKeys: keys})
	check := func(named string, values tokens, want bool) {
		t.Helper()
		_, logOK := logtoken.Verify(values.log, "run")
		_, stateOK := verifyOAuthState(stateGitHubAppInstall, values.state)
		artifactOK := verifyArtifactToken(values.artifact, "scope")
		_, loginErr := openLoginCode(deriveSigningKeys(keys, loginCodeKeyLabel, nil), entry.Code, values.login, time.Now())
		_, sessionOK := proxy.verifySessionCookie(values.session)
		ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
		ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		ctx.Request.AddCookie(&http.Cookie{Name: VerificationCheckCookieName, Value: values.verification})
		verificationOK := proxy.hasVerificationCheck(ctx, "user")
		for kind, ok := range map[string]bool{
			"log": logOK, "OAuth state": stateOK, "artifact": artifactOK, "login code": loginErr == nil,
			"session cookie": sessionOK, "verification cookie": verificationOK,
		} {
			if ok != want {
				t.Errorf("%s %s verified = %t, want %t", named, kind, ok, want)
			}
		}
	}
	check("previous key at 59 minutes", previous, true)
	check("never active key at 59 minutes", foreign, false)
	if ended, err := repository.EndSigningWindow(db); err != nil || ended != crypto.KeyID(old) {
		t.Fatalf("ending the signing window = %q, %v", ended, err)
	}
	check("previous key after its window was ended", previous, false)
	check("active key after the window was ended", current, true)
	if ended, err := repository.EndSigningWindow(db); err != nil || ended != "" {
		t.Fatalf("ending a closed signing window = %q, %v", ended, err)
	}
	if err := db.Exec("UPDATE encryption_keys SET signing_ended_at = NULL").Error; err != nil {
		t.Fatal(err)
	}
	setPromotion(61 * time.Minute)
	check("previous key at 61 minutes", previous, false)
	check("never active key at 61 minutes", foreign, false)
	check("active key at 61 minutes", current, true)
}
