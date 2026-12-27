// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Naming a registry credential on a pull Secret or a run image needs the right to manage that
// credential, on top of managing agent pools. An update that sends nothing new to a registry, such
// as a rename, needs only the latter.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestRegistryCredentialUse_NeedsCredentialRights(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "reguse-" + f.sfx}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "reguse-" + f.sfx, OrganizationScoped: true}
	orgCred := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "reguse-org-" + f.sfx, Type: models.CredentialTypeRegistry, Username: "robot"}
	projectCred := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.orgA.ID, ProjectID: &project.ID, Name: "reguse-proj-" + f.sfx, Type: models.CredentialTypeRegistry, Username: "robot"}
	for _, row := range []any{project, pool, orgCred, projectCred} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	// Each caller manages agent pools; they differ in what they may do with the credentials.
	poolsOnly, ansible, projectWriter := f.user(t, "poolsonly"), f.user(t, "ansible"), f.user(t, "projwrite")
	write := "write"
	poolsTeam := f.team(t, f.orgA, "reguse-pools-"+f.sfx, poolsOnly, ansible, projectWriter)
	ansibleTeam := f.team(t, f.orgA, "reguse-ansible-"+f.sfx, ansible)
	projectTeam := f.team(t, f.orgA, "reguse-project-"+f.sfx, projectWriter)
	teams := []uuid.UUID{poolsTeam.ID, ansibleTeam.ID, projectTeam.ID}
	t.Cleanup(func() {
		f.db.Where("agent_pool_id = ?", pool.ID).Delete(&models.PullSecret{})
		f.db.Where("organization_id = ?", f.orgA.ID).Delete(&models.RunImage{})
		f.db.Where("team_id IN ?", teams).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("team_id IN ?", teams).Delete(&models.TeamProjectAccess{})
		f.db.Where("id IN ?", []uuid.UUID{orgCred.ID, projectCred.ID}).Delete(&models.AnsibleCredential{})
		f.db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
		f.db.Where("id = ?", project.ID).Delete(&models.Project{})
	})
	for _, row := range []any{
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: poolsTeam.ID, ManageAgentPools: true},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: ansibleTeam.ID, ManageAnsible: true},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: projectTeam.ID, ProjectID: project.ID, Access: &write},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	orgs := repository.NewOrganizationRepository(f.db)
	rbacSvc := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	pulls := NewPullSecretHandler(repository.NewAgentPoolRepository(f.db), repository.NewPullSecretRepository(f.db), f.db, f.authSvc, rbacSvc)
	images := NewRunImageHandler(f.db, orgs, f.authSvc, rbacSvc)
	r := platformAdminRouter()
	r.POST("/api/v2/agent-pools/:id/pull-secrets", pulls.Create)
	r.PATCH("/api/v2/pull-secrets/:id", pulls.Update)
	r.POST("/api/v2/organizations/:name/run-images", images.Create)
	r.PATCH("/api/v2/run-images/:id", images.Update)

	send := func(t *testing.T, as *models.User, method, path, attrs string, want int) string {
		t.Helper()
		rec := platformAdminCall(t, r, method, path, browserAs(as), `{"data":{"attributes":`+attrs+`}}`)
		if rec.Code != want {
			t.Fatalf("%s %s %s = %d %s, want %d", method, path, attrs, rec.Code, rec.Body.String(), want)
		}
		var doc struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
		return doc.Data.ID
	}
	secretsPath := "/api/v2/agent-pools/" + pool.ID.String() + "/pull-secrets"
	imagesPath := "/api/v2/organizations/" + f.orgA.Name + "/run-images"
	secret := func(name string, cred *models.AnsibleCredential) string {
		return `{"name":"` + name + `","secret-name":"sw-` + name + `","registry":"registry.example","registry-credential-id":"` + cred.ID.String() + `"}`
	}
	image := func(name string, cred *models.AnsibleCredential) string {
		return `{"name":"` + name + `","kind":"tofu","image":"registry.example/team/job:1","registry-credential-id":"` + cred.ID.String() + `"}`
	}

	for _, tc := range []struct {
		name string
		as   *models.User
		cred *models.AnsibleCredential
		want int
	}{
		{"pools-only-org", poolsOnly, orgCred, http.StatusForbidden},
		{"pools-only-project", poolsOnly, projectCred, http.StatusForbidden},
		{"project-writer-org", projectWriter, orgCred, http.StatusForbidden},
		{"project-writer-project", projectWriter, projectCred, http.StatusCreated},
		{"ansible-org", ansible, orgCred, http.StatusCreated},
		{"owner-org", f.owner, orgCred, http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send(t, tc.as, http.MethodPost, secretsPath, secret(tc.name, tc.cred), tc.want)
			send(t, tc.as, http.MethodPost, imagesPath, image(tc.name, tc.cred), tc.want)
			if tc.want != http.StatusForbidden {
				return
			}
			var n int64
			f.db.Model(&models.PullSecret{}).Where("agent_pool_id = ? AND name = ?", pool.ID, tc.name).Count(&n)
			var m int64
			f.db.Model(&models.RunImage{}).Where("organization_id = ? AND name = ?", f.orgA.ID, tc.name).Count(&m)
			if n+m != 0 {
				t.Errorf("a refused create stored %d pull Secrets and %d run images", n, m)
			}
		})
	}

	t.Run("update", func(t *testing.T) {
		secretPath := "/api/v2/pull-secrets/" + send(t, f.owner, http.MethodPost, secretsPath, secret("upd", orgCred), http.StatusCreated)
		imagePath := "/api/v2/run-images/" + send(t, f.owner, http.MethodPost, imagesPath, image("upd", orgCred), http.StatusCreated)
		plainSecret := "/api/v2/pull-secrets/" + send(t, poolsOnly, http.MethodPost, secretsPath, `{"name":"ref","secret-name":"sw-ref","registry":"registry.example","reference":true}`, http.StatusCreated)
		plainImage := "/api/v2/run-images/" + send(t, poolsOnly, http.MethodPost, imagesPath, `{"name":"public","kind":"tofu","image":"registry.example/team/job:1"}`, http.StatusCreated)

		// Nothing about where the credential goes changes.
		send(t, poolsOnly, http.MethodPatch, secretPath, `{"name":"renamed"}`, http.StatusOK)
		send(t, poolsOnly, http.MethodPatch, imagePath, `{"description":"d","image":"registry.example/team/job:2"}`, http.StatusOK)

		credAttr := `"registry-credential-id":"` + orgCred.ID.String() + `"`
		send(t, poolsOnly, http.MethodPatch, plainSecret, `{"reference":false,`+credAttr+`}`, http.StatusForbidden)
		send(t, poolsOnly, http.MethodPatch, plainImage, `{`+credAttr+`}`, http.StatusForbidden)
		send(t, poolsOnly, http.MethodPatch, secretPath, `{"registry":"other.example"}`, http.StatusForbidden)
		send(t, poolsOnly, http.MethodPatch, imagePath, `{"image":"other.example/team/job:1"}`, http.StatusForbidden)

		// A reference-mode Secret that keeps its credential turns into one Stackweaver writes.
		send(t, f.owner, http.MethodPatch, secretPath, `{"reference":true}`, http.StatusOK)
		send(t, poolsOnly, http.MethodPatch, secretPath, `{"reference":false}`, http.StatusForbidden)

		// Dropping the credential discloses nothing.
		send(t, poolsOnly, http.MethodPatch, imagePath, `{"registry-credential-id":""}`, http.StatusOK)
	})

	// The credential's use changes between the read an update is judged by and its write. The stored row
	// keeps that change: an update of what the credential is used for answers 409 and stores nothing, and
	// one of the name stores the name.
	t.Run("concurrent", func(t *testing.T) {
		racing, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), nil)
		if err != nil {
			t.Fatal(err)
		}
		var between func()
		reads := map[string]int{}
		hook := func(tx *gorm.DB) {
			if table := tx.Statement.Table; table == "pull_secrets" || table == "run_images" {
				if reads[table]++; reads[table] == 2 {
					between()
				}
			}
		}
		if err := errors.Join(racing.Callback().Query().Before("gorm:query").Register("test:between-read", hook),
			racing.Callback().Update().Before("gorm:update").Register("test:between-write", hook)); err != nil {
			t.Fatal(err)
		}
		racingPulls := NewPullSecretHandler(repository.NewAgentPoolRepository(racing), repository.NewPullSecretRepository(racing), racing, f.authSvc, rbacSvc)
		racingImages := NewRunImageHandler(racing, orgs, f.authSvc, rbacSvc)
		rr := platformAdminRouter()
		rr.PATCH("/api/v2/pull-secrets/:id", racingPulls.Update)
		rr.PATCH("/api/v2/run-images/:id", racingImages.Update)

		secretID := send(t, f.owner, http.MethodPost, secretsPath, secret("race", orgCred), http.StatusCreated)
		imageID := send(t, f.owner, http.MethodPost, imagesPath, image("race", orgCred), http.StatusCreated)
		for _, tc := range []struct{ table, path, id, use string }{
			{"pull_secrets", "/api/v2/pull-secrets/", secretID, `"secret-name":"sw-raced"`},
			{"run_images", "/api/v2/run-images/", imageID, `"image":"registry.example/team/job:9"`},
		} {
			between = func() {
				if err := f.db.Exec("UPDATE "+tc.table+" SET registry_credential_id = NULL WHERE id = ?", tc.id).Error; err != nil {
					t.Error(err)
				}
			}
			for _, edit := range []struct {
				attributes, name string
				want             int
			}{
				{`"name":"raced",` + tc.use, "race", http.StatusConflict},
				{`"name":"raced"`, "raced", http.StatusOK},
			} {
				if err := f.db.Exec("UPDATE "+tc.table+" SET registry_credential_id = ? WHERE id = ?", orgCred.ID, tc.id).Error; err != nil {
					t.Fatal(err)
				}
				reads[tc.table] = 0
				rec := platformAdminCall(t, rr, http.MethodPatch, tc.path+tc.id, browserAs(poolsOnly), `{"data":{"attributes":{`+edit.attributes+`}}}`)
				if rec.Code != edit.want {
					t.Errorf("%s %s: %d %s, want %d", tc.table, edit.attributes, rec.Code, rec.Body.String(), edit.want)
				}
				if edit.want == http.StatusConflict && !strings.Contains(rec.Body.String(), `"edit_conflict"`) {
					t.Errorf("%s %s: %s, want edit_conflict", tc.table, edit.attributes, rec.Body.String())
				}
				var kept int64
				f.db.Table(tc.table).Where("id = ? AND registry_credential_id IS NULL AND name = ?", tc.id, edit.name).Count(&kept)
				if kept != 1 {
					t.Errorf("%s %s: the row does not keep the other change with the name %s", tc.table, edit.attributes, edit.name)
				}
			}

			// The row is deleted at the same point instead.
			if err := f.db.Exec("UPDATE "+tc.table+" SET registry_credential_id = ? WHERE id = ?", orgCred.ID, tc.id).Error; err != nil {
				t.Fatal(err)
			}
			reads[tc.table] = 0
			between = func() {
				if err := f.db.Exec("DELETE FROM "+tc.table+" WHERE id = ?", tc.id).Error; err != nil {
					t.Error(err)
				}
			}
			rec := platformAdminCall(t, rr, http.MethodPatch, tc.path+tc.id, browserAs(poolsOnly), `{"data":{"attributes":{"name":"raced"}}}`)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s deleted meanwhile: %d %s, want 404", tc.table, rec.Code, rec.Body.String())
			}
		}
	})
}
