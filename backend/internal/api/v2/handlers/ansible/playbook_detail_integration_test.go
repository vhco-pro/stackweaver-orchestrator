// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The API additions of the playbook detail redesign (docs/internal/plans/features/ansible/
// playbook-detail-redesign.md): what the playbook, job and job template resources report, and the
// playbook's source-status and snapshot-file routes.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestPlaybookDetail'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type playbookDetailFixture struct {
	db       *gorm.DB
	router   *gin.Engine
	handler  *PlaybookHandler
	owner    uuid.UUID
	org      *models.Organization
	project  *models.Project
	conn     *models.VCSConnection
	playbook *models.AnsiblePlaybook
	sfx      string
}

// create inserts row and deletes it again when the test ends.
func (f *playbookDetailFixture) create(t *testing.T, row any, cleanup func()) {
	t.Helper()
	if err := f.db.Create(row).Error; err != nil {
		t.Fatalf("seeding %T: %v", row, err)
	}
	t.Cleanup(cleanup)
}

func setupPlaybookDetail(t *testing.T) *playbookDetailFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatalf("connecting to the test database: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrating the test schema: %v", err)
	}
	sfx := uuid.NewString()[:8]
	f := &playbookDetailFixture{db: db, sfx: sfx}

	f.org = &models.Organization{ID: uuid.New(), Name: "pbdetail-org-" + sfx}
	f.create(t, f.org, func() { db.Delete(&models.Organization{}, "id = ?", f.org.ID) })
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "pbdetail-own-" + sfx, Email: "pbdetail-own-" + sfx + "@test.local"}
	f.create(t, owner, func() { db.Delete(&models.User{}, "id = ?", owner.ID) })
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: owner.ID}
	f.create(t, member, func() { db.Delete(&models.OrganizationMember{}, "id = ?", member.ID) })
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "owners"}
	f.create(t, team, func() { db.Delete(&models.Team{}, "id = ?", team.ID) })
	teamMember := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: owner.ID}
	f.create(t, teamMember, func() { db.Delete(&models.TeamMember{}, "id = ?", teamMember.ID) })
	f.project = &models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "pbdetail-proj-" + sfx}
	f.create(t, f.project, func() { db.Delete(&models.Project{}, "id = ?", f.project.ID) })
	f.conn = &models.VCSConnection{ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, InstallationID: "4242", AccountName: "pbdetail-" + sfx}
	f.create(t, f.conn, func() { db.Delete(&models.VCSConnection{}, "id = ?", f.conn.ID) })
	f.playbook = &models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: f.project.ID, Name: "pbdetail-pb-" + sfx, PlaybookPath: "site.yml",
		VCSConnectionID: &f.conn.ID, VCSRepository: "acme/playbooks", VCSBranch: "main", SourceMode: models.PlaybookSourceModeCached,
	}
	f.create(t, f.playbook, func() { db.Delete(&models.AnsiblePlaybook{}, "id = ?", f.playbook.ID) })
	f.owner = owner.ID

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo)
	f.handler = NewPlaybookHandler(
		repository.NewAnsiblePlaybookRepository(db), repository.NewAnsibleJobTemplateRepository(db), repository.NewAnsibleJobRepository(db),
		repository.NewAnsibleScheduleRepository(db), projectRepo, orgRepo, authService, rbacService,
		nil, nil, repository.NewVCSConnectionRepository(db), nil,
	)
	gin.SetMode(gin.TestMode)
	f.router = gin.New()
	f.router.Use(func(c *gin.Context) {
		if user := c.GetHeader("X-Test-User"); user != "" {
			c.Set("user_id", uuid.MustParse(user))
		} else {
			c.Set("user_id", owner.ID)
		}
		c.Next()
	})
	// The /api/v2 group runs the RBAC lookup memo after authentication.
	f.router.Use(middleware.RBACLookupMemo())
	// The paths and parameter names of ansible_routes.go.
	f.router.GET("/ansible/playbooks/:id", f.handler.GetPlaybook)
	return f
}

// get answers GET path for the fixture's owner, or for user when one is given.
func (f *playbookDetailFixture) get(t *testing.T, path string, user ...uuid.UUID) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if len(user) > 0 {
		req.Header.Set("X-Test-User", user[0].String())
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	var body map[string]any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("GET %s answered %d with a body that is not JSON: %s", path, w.Code, w.Body.String())
		}
	}
	return w.Code, body
}

func attributesOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	data, ok := body["data"].(map[string]any)
	if !ok {
		t.Fatalf("the response has no resource: %v", body)
	}
	attrs, _ := data["attributes"].(map[string]any)
	return attrs
}

// publish stores an upload for the fixture's playbook and publishes it, as a completed capture does.
func (f *playbookDetailFixture) publish(t *testing.T, commit, subject, author string) *models.PlaybookSnapshotUpload {
	t.Helper()
	now := time.Now()
	upload := &models.PlaybookSnapshotUpload{
		ID: uuid.New(), PlaybookID: f.playbook.ID, WorkItemID: "wi-" + uuid.NewString()[:8], Attempt: 1, Sequence: 1,
		Commit: commit, CommitSubject: subject, CommitAuthor: author, SHA256: strings.Repeat("a", 64), SizeBytes: 7, StoredAt: &now,
	}
	f.create(t, upload, func() { f.db.Delete(&models.PlaybookSnapshotUpload{}, "id = ?", upload.ID) })
	if err := f.db.Model(f.playbook).Updates(map[string]any{
		"published_snapshot_id": upload.ID, "published_snapshot_sequence": 1, "published_snapshot_source": f.playbook.SnapshotSource(),
		"cached_commit": commit, "cached_at": now, "cached_size_bytes": 7,
	}).Error; err != nil {
		t.Fatal(err)
	}
	return upload
}

// TestPlaybookDetailPlaybookReportsItsSnapshotCommit (AC-10): the playbook resource names the
// published snapshot's commit subject and author, and whether the snapshot is still current.
func TestPlaybookDetailPlaybookReportsItsSnapshotCommit(t *testing.T) {
	f := setupPlaybookDetail(t)
	path := "/ansible/playbooks/" + f.playbook.ID.String()

	_, body := f.get(t, path)
	attrs := attributesOf(t, body)
	for _, key := range []string{"cached-commit-subject", "cached-commit-author", "snapshot-current"} {
		if _, ok := attrs[key]; !ok {
			t.Errorf("an unsynced playbook omits %q; the page detects the field by its key", key)
		}
	}
	if attrs["snapshot-current"] != false || attrs["cached-commit-subject"] != "" {
		t.Errorf("an unsynced playbook reports %v / %q", attrs["snapshot-current"], attrs["cached-commit-subject"])
	}

	f.publish(t, "abc123", "Pin the kernel", "Ada")
	_, body = f.get(t, path)
	attrs = attributesOf(t, body)
	if attrs["cached-commit-subject"] != "Pin the kernel" || attrs["cached-commit-author"] != "Ada" || attrs["snapshot-current"] != true {
		t.Errorf("after a sync the playbook reports %q by %q, current %v", attrs["cached-commit-subject"], attrs["cached-commit-author"], attrs["snapshot-current"])
	}

	if err := f.db.Model(f.playbook).Update("playbook_path", "other.yml").Error; err != nil {
		t.Fatal(err)
	}
	_, body = f.get(t, path)
	if attrs = attributesOf(t, body); attrs["snapshot-current"] != false {
		t.Errorf("after a source edit the snapshot is still reported current")
	}
}
