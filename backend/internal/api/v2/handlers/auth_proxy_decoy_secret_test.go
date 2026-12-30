// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// decoyIDs signs in as an unknown account and returns the user and organization ID the login pages
// answer with.
func decoyIDs(t *testing.T, config AuthProxyConfig) [2]string {
	t.Helper()
	upstream := fakeUpstream(map[string]any{"ignoreUnknownUsernames": true}, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":5,"message":"User not found"}`))
	})
	defer upstream.Close()
	config.ZitadelInternalURL, config.PAT = upstream.URL, "pat"
	proxy := NewAuthProxy(config)
	defer proxy.StopDecoyOrgIDsSweeper()

	created := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(created)
	c.Request = newTestRequestWithBody(http.MethodPost, "/auth/sessions", `{"checks":{"user":{"loginName":"ghost@example.com"}}}`)
	proxy.CreateSession(c)
	require.Equal(t, http.StatusCreated, created.Code, created.Body)
	var session struct{ SessionID string }
	require.NoError(t, json.Unmarshal(created.Body.Bytes(), &session))

	read := httptest.NewRecorder()
	c, _ = gin.CreateTestContext(read)
	c.Request = newTestRequest(http.MethodGet, "/auth/sessions/"+session.SessionID)
	c.Params = gin.Params{{Key: "id", Value: session.SessionID}}
	for _, cookie := range created.Result().Cookies() {
		c.Request.AddCookie(cookie)
	}
	proxy.GetSession(c)
	var body struct {
		Session struct {
			Factors struct {
				User struct{ ID, OrganizationID string }
			}
		}
	}
	require.NoError(t, json.Unmarshal(read.Body.Bytes(), &body), read.Body)
	user := body.Session.Factors.User
	require.Len(t, user.ID, 18, read.Body)
	return [2]string{user.ID, user.OrganizationID}
}

// An installation answers for an unknown account with the same IDs before the upgrade that stores
// the decoy secret, after it and after a rotation. Only a reset changes them.
func TestDecoyIDsStayTheSameUntilTheyAreReset(t *testing.T) {
	db, _ := schematest.StartupDatabase(t)
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	old, err := crypto.NewKeyring(oldKey)
	require.NoError(t, err)
	stored := func(ring *crypto.Keyring) AuthProxyConfig {
		return AuthProxyConfig{StoredDecoySecret: func() []byte {
			secret, err := repository.ReadDecoySecret(db, ring)
			require.NoError(t, err)
			return secret
		}}
	}
	// The release before derived the secret from its key.
	before := decoyIDs(t, AuthProxyConfig{EncryptionKey: oldKey})
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{}))
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: old}))
	require.Equal(t, before, decoyIDs(t, stored(old)), "after the upgrade")

	rotated, err := crypto.NewKeyring(newKey, oldKey)
	require.NoError(t, err)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: rotated}))
	require.NoError(t, db.Exec("UPDATE encryption_keys SET active = false").Error)
	require.NoError(t, db.Exec("UPDATE encryption_keys SET active = true, promoted_at = now() WHERE key_id = ?", crypto.KeyID(newKey)).Error)
	require.NoError(t, repository.UseRecordedEncryptionKey(db, rotated))
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: rotated}))
	require.Equal(t, before, decoyIDs(t, stored(rotated)), "after a promotion")

	require.NoError(t, repository.ResetDecoySecret(db, rotated))
	var row models.PlatformSecret
	require.NoError(t, db.Take(&row).Error)
	require.True(t, rotated.UnderSealingKey(row.Value))
	after := decoyIDs(t, stored(rotated))
	require.NotEqual(t, before[0], after[0])
	require.NotEqual(t, before[1], after[1])
	require.Equal(t, after, decoyIDs(t, stored(rotated)), "after the reset")

	// keys forget empties the secret with a lost key. The next start stores a new one.
	require.NoError(t, db.Session(&gorm.Session{AllowGlobalUpdate: true}).Model(&models.PlatformSecret{}).Update("value", "").Error)
	_, err = repository.ReadDecoySecret(db, rotated)
	require.Error(t, err)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: rotated}))
	require.NotEqual(t, after, decoyIDs(t, stored(rotated)))
}

// A new installation has answered nobody yet, so its secret does not come from the key.
func TestDecoySecretOfANewInstallationIsRandom(t *testing.T) {
	db, _ := schematest.StartupDatabase(t)
	key := bytes.Repeat([]byte{1}, 32)
	ring, err := crypto.NewKeyring(key)
	require.NoError(t, err)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring}))
	secret, err := repository.ReadDecoySecret(db, ring)
	require.NoError(t, err)
	derived, err := repository.DeriveDecoySecret(key)
	require.NoError(t, err)
	require.NotEqual(t, derived, secret)
	require.Equal(t, deriveProxyKey(key, decoyKeyLabel), derived, "the derivation of earlier releases")
}
