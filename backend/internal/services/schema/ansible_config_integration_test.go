// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestStartSealsStoredAnsibleConfigs(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	key := testKey(t, "0123456789abcdef0123456789abcdef")
	models.SetPlanOutputSealer(key)
	t.Cleanup(func() { models.SetPlanOutputSealer(nil) })

	const content = "[defaults]\nforks = 10\n"
	userID, id := uuid.New(), uuid.New()
	mustExec(t, db, "INSERT INTO users (id, zitadel_subject, email) VALUES (?, ?, ?)", userID, userID.String(), userID.String()+"@test.local")
	mustExec(t, db, "INSERT INTO ansible_configs (id, organization_id, created_by_id, updated_by_id, config_content) VALUES (?, ?, ?, ?, ?)", id, w.org, userID, userID, content)
	stored := func() string {
		return scalar[string](t, db, "SELECT config_content FROM ansible_configs WHERE id = ?", id)
	}
	// The separate migration command leaves the existing text for API startup.
	cli := migration{opts: Options{RefuseAuditLegacyRename: true}}
	if err := withLockedSession(t.Context(), db, false, cli.sealAnsibleConfigs); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != content {
		t.Fatal("the migration command changed the stored file before API startup")
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	sealed := stored()
	if sealed == content || sealed == "" {
		t.Fatal("API startup left the stored file in plaintext or lost its content")
	}
	repo := repository.NewAnsibleConfigRepository(db)
	got, err := repo.GetByOrganization(w.org)
	if err != nil || string(got.ConfigContent) != content {
		t.Fatalf("reading configuration after startup: %v, %v", got, err)
	}

	got.ConfigContent = "[defaults]\nforks = 11\n"
	if err := repo.Upsert(got); err != nil {
		t.Fatal(err)
	}
	updated := stored()
	if updated == sealed || updated == string(got.ConfigContent) {
		t.Fatal("updating the file did not store new encrypted content")
	}

	project := models.AnsibleConfig{ProjectID: &w.project, CreatedByID: userID, UpdatedByID: userID, ConfigContent: content}
	if err := repo.Upsert(&project); err != nil {
		t.Fatal(err)
	}
	if raw := scalar[string](t, db, "SELECT config_content FROM ansible_configs WHERE id = ?", project.ID); raw == content || raw == "" {
		t.Fatal("creating the file did not store encrypted content")
	}

	wrong := testKey(t, "fedcba9876543210fedcba9876543210")
	models.SetPlanOutputSealer(wrong)
	for _, opts := range []Options{{StateCrypto: wrong}, {StateCrypto: wrong, RefuseAuditLegacyRename: true}} {
		if err := Migrate(t.Context(), db, opts); err == nil || !strings.Contains(err.Error(), "ENCRYPTION_KEY") {
			t.Errorf("checking an unrelated encryption key: got %v, want an ENCRYPTION_KEY error", err)
		}
		if stored() != updated {
			t.Fatal("startup with the wrong key changed the stored file")
		}
	}
	models.SetPlanOutputSealer(key)
	if err := Migrate(t.Context(), db, Options{StateCrypto: key}); err != nil {
		t.Fatal(err)
	}
	if stored() != updated {
		t.Error("a second start rewrote the encrypted file")
	}
}
