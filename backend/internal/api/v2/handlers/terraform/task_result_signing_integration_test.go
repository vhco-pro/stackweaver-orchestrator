// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestTaskResultSigningAcrossPromotion(t *testing.T) {
	db, _ := schematest.StartupDatabase(t)
	old := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	next := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	neverActive := []byte("cccccccccccccccccccccccccccccccc")
	issuer, err := crypto.NewKeyring(old, next, neverActive)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := crypto.NewKeyring(next, old, neverActive)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Migrate(t.Context(), db, schema.Options{StateCrypto: issuer}); err != nil {
		t.Fatal(err)
	}
	before := taskTokenKeys
	t.Cleanup(func() { SetTaskTokenSigningKeys(before) })
	issue := func(keys crypto.SigningKeys) string {
		SetTaskTokenSigningKeys(keys)
		return MintTaskPlanToken(TaskPlanTokenClaims{ResultID: "result", RunID: "run", StageID: "stage", WorkspaceID: "workspace", Purpose: "callback"})
	}
	issuerKeys := repository.EncryptionSigningKeys(db, issuer)
	oldTokens := issue(issuerKeys)
	heldTokens := issue(crypto.FixedSigningKey(neverActive))
	setPromotion := func(elapsed time.Duration) {
		t.Helper()
		promoted := time.Now().Add(-elapsed)
		if err := db.Model(&models.EncryptionKey{}).Where("key_id = ?", crypto.KeyID(old)).
			Updates(map[string]any{"active": false, "promoted_at": promoted.Add(-time.Hour)}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Model(&models.EncryptionKey{}).Where("key_id = ?", crypto.KeyID(next)).
			Updates(map[string]any{"active": true, "promoted_at": promoted}).Error; err != nil {
			t.Fatal(err)
		}
	}
	check := func(name, token string, want bool) {
		t.Helper()
		result, run, ok := verifyTaskResultToken(token)
		if ok != want || ok && (result != "result" || run != "run") {
			t.Errorf("%s verified = %t, want %t", name, ok, want)
		}
	}
	setPromotion(59 * time.Minute)
	newTokens := issue(issuerKeys)
	SetTaskTokenSigningKeys(repository.EncryptionSigningKeys(db, verifier))
	check("previous key at 59 minutes", oldTokens, true)
	check("never active key at 59 minutes", heldTokens, false)
	if _, err := repository.EndSigningWindow(db); err != nil {
		t.Fatal(err)
	}
	check("previous key after its window was ended", oldTokens, false)
	check("active key after the window was ended", newTokens, true)
	if err := db.Exec("UPDATE encryption_keys SET signing_ended_at = NULL").Error; err != nil {
		t.Fatal(err)
	}
	setPromotion(61 * time.Minute)
	check("previous key at 61 minutes", oldTokens, false)
	check("never active key at 61 minutes", heldTokens, false)
	check("active key at 61 minutes", newTokens, true)
}
