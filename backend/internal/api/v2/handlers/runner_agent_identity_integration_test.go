// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The per-run identity a job's artifacts carry (#933, D8, AC37): a stable subject for every kind of
// launch, and no job handed its artifacts without an identity its organization configured.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set, except the tests of the direct
// job's subject, which fail without it. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestRunnerIdentity

//go:build integration

package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/oidc"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// requireIdentityDatabase fails a selected test that has no database to run on, where the fixture
// would skip it: a run that reports success must have read the issued subjects.
func requireIdentityDatabase(t *testing.T) {
	t.Helper()
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL is required: this test is the proof of the subject a job is issued")
	}
}

// identityRouter is the artifacts route over a handler holding the OIDC services. configured seeds
// all four providers on the fixture's organization.
func identityRouter(t *testing.T, f *agentPrepFixture, configured bool) *gin.Engine {
	t.Helper()
	h := identityHandler(t, f, configured)
	return f.router(func(authed *gin.RouterGroup) { authed.GET("/jobs/:id/artifacts", h.GetJobArtifacts) })
}

// identityHandler is the handler behind identityRouter.
func identityHandler(t *testing.T, f *agentPrepFixture, configured bool) *RunnerAgentHandler {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	signingKey, err := oidc.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if configured {
		sfx := uuid.NewString()[:8]
		azure := &models.AzureOIDCConfiguration{ClientID: "az-" + sfx, SubscriptionID: "sub", TenantID: "tenant", OrganizationID: f.orgA}
		aws := &models.AWSOIDCConfiguration{RoleARN: "arn:aws:iam::123456789012:role/sw-" + sfx, OrganizationID: f.orgA}
		gcp := &models.GCPOIDCConfiguration{ServiceAccountEmail: "sw-" + sfx + "@p.iam.gserviceaccount.com", ProjectNumber: "42", WorkloadProviderName: "projects/42/locations/global/workloadIdentityPools/p/providers/sw", OrganizationID: f.orgA}
		vault := &models.VaultOIDCConfiguration{Address: "https://vault.example.test:8200", RoleName: "sw-" + sfx, OrganizationID: f.orgA}
		for _, cfg := range []any{azure, aws, gcp, vault} {
			if err := f.db.Create(cfg).Error; err != nil {
				t.Fatalf("seeding %T: %v", cfg, err)
			}
		}
		t.Cleanup(func() {
			f.db.Where("id = ?", azure.ID).Delete(&models.AzureOIDCConfiguration{})
			f.db.Where("id = ?", aws.ID).Delete(&models.AWSOIDCConfiguration{})
			f.db.Where("id = ?", gcp.ID).Delete(&models.GCPOIDCConfiguration{})
			f.db.Where("id = ?", vault.ID).Delete(&models.VaultOIDCConfiguration{})
		})
	}
	h := &RunnerAgentHandler{
		db: f.db, ansibleJobRepo: repository.NewAnsibleJobRepository(f.db), playbookRepo: repository.NewAnsiblePlaybookRepository(f.db),
		vcsRegistry: vcs.NewProviderRegistry(nil, nil, nil, nil), storageClient: newSnapshotStore(),
	}
	h.SetOIDCServices(repository.NewAzureOIDCConfigurationRepository(f.db), repository.NewAWSOIDCConfigurationRepository(f.db),
		repository.NewGCPOIDCConfigurationRepository(f.db), repository.NewVaultOIDCConfigurationRepository(f.db),
		oidc.NewTokenService(signingKey, "https://stackweaver.example.com"))
	return h
}

// seedTemplate is a job template of the fixture's project.
func seedTemplate(t *testing.T, f *agentPrepFixture, name string, playbookID uuid.UUID) *models.AnsibleJobTemplate {
	t.Helper()
	tpl := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.projectA, PlaybookID: playbookID, InventoryID: f.inventory, Name: name}
	if err := f.db.Create(tpl).Error; err != nil {
		t.Fatalf("seeding the template: %v", err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", tpl.ID).Delete(&models.AnsibleJobTemplate{}) })
	return tpl
}

func pendingOnPool(f *agentPrepFixture, job models.AnsibleJob) *models.AnsibleJob {
	job.Status = models.AnsibleJobStatusPending
	job.AgentPoolID = &f.poolA
	return &job
}

// tokenSubjectAndType reads the sub and stackweaver_resource_type claims of an issued token.
func tokenSubjectAndType(t *testing.T, token string) (subject, resourceType string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Sub          string `json:"sub"`
		ResourceType string `json:"stackweaver_resource_type"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Sub, claims.ResourceType
}

// identityTokenKeys are the four tokens the artifacts carry for a fully configured organization.
var identityTokenKeys = []string{"AZURE_FEDERATED_TOKEN", "AWS_WEB_IDENTITY_TOKEN", "GCP_OIDC_RAW_TOKEN", "VAULT_OIDC_RAW_TOKEN"}

// issuedIdentity is the one subject and resource type all four tokens of a job's artifacts carry.
func issuedIdentity(t *testing.T, r *gin.Engine, jobID uuid.UUID) (subject, resourceType string) {
	t.Helper()
	env, _ := getArtifacts(t, r, jobID)["environment_vars"].(map[string]any)
	for i, k := range identityTokenKeys {
		token, _ := env[k].(string)
		if token == "" {
			t.Fatalf("the artifacts lack %s", k)
		}
		sub, typ := tokenSubjectAndType(t, token)
		if i > 0 && (sub != subject || typ != resourceType) {
			t.Fatalf("%s carries %q (%s), the first token %q (%s)", k, sub, typ, subject, resourceType)
		}
		subject, resourceType = sub, typ
	}
	return subject, resourceType
}

// TestRunnerIdentity_AnsibleSubjectIsStableAcrossLaunches pins that every job kind the platform
// names with a colon gets its tokens, under a subject a cloud trust can name exactly.
func TestRunnerIdentity_AnsibleSubjectIsStableAcrossLaunches(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := identityRouter(t, f, true)
	pb := f.seedPlaybook(t, playbookSpec{noVCS: true})
	template := "deploy-" + uuid.NewString()[:8]
	tpl := seedTemplate(t, f, template, pb.ID)

	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectA).Error; err != nil {
		t.Fatal(err)
	}
	var org models.Organization
	if err := f.db.First(&org, "id = ?", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	subject := func(name string) string {
		return "organization:" + org.Name + ":project:" + project.Name + ":job:" + name + ":run"
	}

	for _, tt := range []struct {
		name string
		job  models.AnsibleJob
		want string
	}{
		{"ad hoc", models.AnsibleJob{JobType: models.AnsibleJobTypeAdHoc, Module: "shell", ModuleArgs: "true", Name: "Ad hoc: shell"}, "adhoc-shell"},
		{"from a template", models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: template + " - 2026-11-02 15:04:05"}, template},
		{"ad hoc relaunch", models.AnsibleJob{JobType: models.AnsibleJobTypeAdHoc, Module: "shell", ModuleArgs: "true", Name: "Relaunch: Ad hoc: shell"}, "adhoc-shell"},
		{"template slice", models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, SliceNumber: 1, SliceCount: 3, Name: template + " - 2026-11-02 15:04:05 (slice 1/3)"}, template},
		{"template relaunch", models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: "Relaunch: " + template + " - 2026-11-02 15:04:05"}, template},
		{"template job named as a direct job would be", models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: "patch-web"}, template},
	} {
		t.Run(tt.name, func(t *testing.T) {
			job := f.seedJobRow(t, pendingOnPool(f, tt.job))
			got, typ := issuedIdentity(t, r, job.ID)
			if got != subject(tt.want) {
				t.Errorf("subject = %q, want %q", got, subject(tt.want))
			}
			if typ != "job" {
				t.Errorf("stackweaver_resource_type = %q, want job", typ)
			}
		})
	}
}

// TestRunnerIdentity_DirectJobsHaveTheirOwnSubject pins that a job launched without a template, and
// a relaunch of one, is issued a subject of its own type (#1438, D6, AC-10). Its name is the
// caller's, so under the job type a direct job named after a template, or adhoc-<module>, would be
// issued that template's or Run Command's subject and a cloud trust written for those would admit
// the caller's playbook.
func TestRunnerIdentity_DirectJobsHaveTheirOwnSubject(t *testing.T) {
	requireIdentityDatabase(t)
	f := setupAgentPrepFixture(t)
	r := identityRouter(t, f, true)
	pb := f.seedPlaybook(t, playbookSpec{noVCS: true})
	template := "deploy-" + uuid.NewString()[:8]
	tpl := seedTemplate(t, f, template, pb.ID)

	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectA).Error; err != nil {
		t.Fatal(err)
	}
	var org models.Organization
	if err := f.db.First(&org, "id = ?", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	prefix := "organization:" + org.Name + ":project:" + project.Name + ":"

	// The subjects a direct job must never be issued, as the real issuer hands them out here.
	templateJob := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: template + " - 2026-11-02 15:04:05"}))
	templateSubject, _ := issuedIdentity(t, r, templateJob.ID)
	if templateSubject != prefix+"job:"+template+":run" {
		t.Fatalf("the template job's subject = %q", templateSubject)
	}
	adHocJob := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{JobType: models.AnsibleJobTypeAdHoc, Module: "shell", ModuleArgs: "true", Name: "Ad hoc: shell"}))
	adHocSubject, _ := issuedIdentity(t, r, adHocJob.ID)
	if adHocSubject != prefix+"job:adhoc-shell:run" {
		t.Fatalf("the ad hoc job's subject = %q", adHocSubject)
	}

	for _, tt := range []struct {
		name string
		job  models.AnsibleJob
		want string
	}{
		{"named after a template", models.AnsibleJob{PlaybookID: &pb.ID, Name: template}, template},
		{"named as an ad hoc command's subject", models.AnsibleJob{PlaybookID: &pb.ID, Name: "adhoc-shell"}, "adhoc-shell"},
		{"check mode", models.AnsibleJob{PlaybookID: &pb.ID, JobType: models.AnsibleJobTypeCheck, Name: "patch-web"}, "patch-web"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			job := f.seedJobRow(t, pendingOnPool(f, tt.job))
			got, typ := issuedIdentity(t, r, job.ID)
			if want := prefix + "direct_job:" + tt.want + ":run"; got != want {
				t.Errorf("subject = %q, want %q", got, want)
			}
			if typ != "direct_job" {
				t.Errorf("stackweaver_resource_type = %q, want direct_job", typ)
			}
			if got == templateSubject || got == adHocSubject {
				t.Errorf("a direct job was issued %q, the subject of another kind of job", got)
			}
		})
	}

	// Relaunches made by the service the relaunch route calls, so a relaunch that stopped copying the
	// template or the job type of its original is issued another subject here.
	relaunch := relauncher(t, f)
	for _, tt := range []struct {
		name     string
		original models.AnsibleJob
		want     string
		wantType string
	}{
		{"direct job named after a template", models.AnsibleJob{PlaybookID: &pb.ID, Name: template}, prefix + "direct_job:" + template + ":run", "direct_job"},
		{"direct job named as an ad hoc command's subject", models.AnsibleJob{PlaybookID: &pb.ID, Name: "adhoc-shell"}, prefix + "direct_job:adhoc-shell:run", "direct_job"},
		{"template job", models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: template + " - 2026-11-02 15:04:05"}, templateSubject, "job"},
		{"ad hoc command", models.AnsibleJob{JobType: models.AnsibleJobTypeAdHoc, Module: "shell", ModuleArgs: "true", Name: "Ad hoc: shell"}, adHocSubject, "job"},
	} {
		t.Run("relaunch of a "+tt.name, func(t *testing.T) {
			original := f.seedJobRow(t, pendingOnPool(f, tt.original))
			first := relaunch(t, original.ID)
			for kind, id := range map[string]uuid.UUID{"relaunch": first, "relaunch of the relaunch": relaunch(t, first)} {
				if got, typ := issuedIdentity(t, r, id); got != tt.want || typ != tt.wantType {
					t.Errorf("%s: subject = %q (%s), want %q (%s)", kind, got, typ, tt.want, tt.wantType)
				}
			}
		})
	}

	// Deleting a template sets template_id of its jobs to null, so what the job stores decides.
	t.Run("a job whose template was deleted", func(t *testing.T) {
		gone := "retired-" + uuid.NewString()[:8]
		goneTpl := seedTemplate(t, f, gone, pb.ID)
		named := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &goneTpl.ID, Name: gone}))
		stamped := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &goneTpl.ID, Name: gone + " - 2026-11-02 15:04:05"}))
		if err := f.db.Where("id = ?", goneTpl.ID).Delete(&models.AnsibleJobTemplate{}).Error; err != nil {
			t.Fatalf("deleting the template: %v", err)
		}
		var stored models.AnsibleJob
		if err := f.db.Select("template_id").First(&stored, "id = ?", named.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.TemplateID != nil {
			t.Fatalf("the job still names its deleted template %s", stored.TemplateID)
		}

		got, typ := issuedIdentity(t, r, named.ID)
		if want := prefix + "direct_job:" + gone + ":run"; got != want || typ != "direct_job" {
			t.Errorf("subject = %q (%s), want %q (direct_job)", got, typ, want)
		}
		rec := runnerGet(t, r, "a1", "/api/v2/runner/jobs/"+stamped.ID.String()+"/artifacts")
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "per-run identity") {
			t.Errorf("the timestamped job: status = %d, want the identity refusal (%s)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "eyJ") {
			t.Errorf("the refusal carries a token: %s", rec.Body.String())
		}
	})
}

// relauncher relaunches a job of the fixture as POST /ansible/jobs/:id/actions/relaunch does, and
// returns the new job. The project may use pool A, which a relaunch checks.
func relauncher(t *testing.T, f *agentPrepFixture) func(t *testing.T, id uuid.UUID) uuid.UUID {
	t.Helper()
	if err := f.db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?)", f.poolA, f.projectA).Error; err != nil {
		t.Fatalf("allowing the project on the pool: %v", err)
	}
	t.Cleanup(func() {
		if err := f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", f.poolA, f.projectA).Error; err != nil {
			t.Errorf("removing the pool's project: %v", err)
		}
	})
	svc := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db),
		repository.NewProjectRepository(f.db), nil)
	return func(t *testing.T, id uuid.UUID) uuid.UUID {
		t.Helper()
		job, err := svc.RelaunchJob(t.Context(), id, nil)
		if err != nil {
			t.Fatalf("relaunching the job: %v", err)
		}
		t.Cleanup(func() {
			if err := f.db.Where("id = ?", job.ID).Delete(&models.AnsibleJob{}).Error; err != nil {
				t.Errorf("removing the relaunched job: %v", err)
			}
		})
		return job.ID
	}
}

// onQuery runs do once, at the first query of the fixture's database that match accepts: before the
// query is sent, or after it when after is set. do runs on a connection of its own and commits.
func onQuery(t *testing.T, f *agentPrepFixture, after bool, match func(tx *gorm.DB) bool, do func()) (fired func() bool) {
	t.Helper()
	done := false
	hook := func(tx *gorm.DB) {
		if !done && match(tx) {
			done = true
			do()
		}
	}
	name := "test:on-query-" + uuid.NewString()[:8]
	callbacks := f.db.Callback().Query()
	var err error
	if after {
		err = callbacks.After("gorm:query").Register(name, hook)
	} else {
		err = callbacks.Before("gorm:query").Register(name, hook)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Callback().Query().Remove(name); err != nil {
			t.Errorf("removing the query hook: %v", err)
		}
	})
	return func() bool { return done }
}

// locksJobRow matches the final authorization's read of the job, which locks it.
func locksJobRow(tx *gorm.DB) bool {
	_, locking := tx.Statement.Clauses["FOR"]
	_, job := tx.Statement.Dest.(*models.AnsibleJob)
	return locking && job
}

// TestRunnerIdentity_TemplateDeletedBeforeTheHandout deletes the template after the job's tokens were
// minted and before the final authorization locks the job (#1438, D6, AC-10): the job stores no
// template then, so the prepared job subject is not handed out.
func TestRunnerIdentity_TemplateDeletedBeforeTheHandout(t *testing.T) {
	requireIdentityDatabase(t)
	for _, tt := range []struct {
		name       string
		configured bool
		want       int
	}{
		{"with an identity", true, http.StatusConflict},
		// Nothing was minted, so the job's template decides nothing it is handed.
		{"without one", false, http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			r := identityRouter(t, f, tt.configured)
			pb := f.seedPlaybook(t, playbookSpec{noVCS: true})
			template := "deploy-" + uuid.NewString()[:8]
			tpl := seedTemplate(t, f, template, pb.ID)
			job := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: template}))
			fired := onQuery(t, f, false, locksJobRow, func() {
				if err := f.db.Where("id = ?", tpl.ID).Delete(&models.AnsibleJobTemplate{}).Error; err != nil {
					t.Errorf("deleting the template: %v", err)
				}
			})

			rec := runnerGet(t, r, "a1", "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts")
			if !fired() {
				t.Fatal("the final authorization did not lock the job; the template was never deleted")
			}
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d (%s)", rec.Code, tt.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "eyJ") {
				t.Errorf("the answer carries a token: %s", rec.Body.String())
			}
			if tt.configured && !strings.Contains(rec.Body.String(), "per-run identity") {
				t.Errorf("the refusal does not give the reason: %s", rec.Body.String())
			}
			// The job remains and asks again under what it stores now.
			if tt.configured {
				if got, typ := issuedIdentity(t, r, job.ID); !strings.HasSuffix(got, ":direct_job:"+template+":run") || typ != "direct_job" {
					t.Errorf("the next handout's subject = %q (%s), want direct_job:%s", got, typ, template)
				}
			}
		})
	}
}

// TestRunnerIdentity_OneNamePerHandout renames the template right after the handout read its name: the
// four providers' tokens of the job carry one subject, the name that was read.
func TestRunnerIdentity_OneNamePerHandout(t *testing.T) {
	requireIdentityDatabase(t)
	f := setupAgentPrepFixture(t)
	r := identityRouter(t, f, true)
	pb := f.seedPlaybook(t, playbookSpec{noVCS: true})
	template := "deploy-" + uuid.NewString()[:8]
	tpl := seedTemplate(t, f, template, pb.ID)
	job := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: template}))
	readsName := func(tx *gorm.DB) bool {
		_, ok := tx.Statement.Dest.(*models.AnsibleJobTemplate)
		return ok && slices.Equal(tx.Statement.Selects, []string{"name"})
	}
	fired := onQuery(t, f, true, readsName, func() {
		if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", tpl.ID).Update("name", "renamed-"+template).Error; err != nil {
			t.Errorf("renaming the template: %v", err)
		}
	})

	got, typ := issuedIdentity(t, r, job.ID)
	if !fired() {
		t.Fatal("the handout did not read the template's name; it was never renamed")
	}
	if !strings.HasSuffix(got, ":job:"+template+":run") || typ != "job" {
		t.Errorf("subject = %q (%s), want the name that was read, %s", got, typ, template)
	}
}

// TestRunnerIdentity_AJobNeverRunsWithoutItsIdentity pins that both engines refuse the artifacts,
// naming the reason, when an identity the organization configured cannot be minted. A job left to
// run would act as whatever identity its machine has.
func TestRunnerIdentity_AJobNeverRunsWithoutItsIdentity(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := identityRouter(t, f, true)
	pb := f.seedPlaybook(t, playbookSpec{noVCS: true})

	refused := func(t *testing.T, id, wantInDetail string) {
		t.Helper()
		rec := runnerGet(t, r, "a1", "/api/v2/runner/jobs/"+id+"/artifacts")
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409 (%s)", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, "per-run identity") || !strings.Contains(body, wantInDetail) {
			t.Errorf("the refusal does not give the reason: %s", body)
		}
		if strings.Contains(body, "eyJ") {
			t.Errorf("the refusal carries a token: %s", body)
		}
	}

	t.Run("an Ansible template whose name cannot be a subject", func(t *testing.T) {
		name := "deploy:" + uuid.NewString()[:8]
		tpl := seedTemplate(t, f, name, pb.ID)
		job := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, TemplateID: &tpl.ID, Name: "run"}))
		refused(t, job.ID.String(), name)
	})
	t.Run("an Ansible job whose own name cannot be a subject", func(t *testing.T) {
		job := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, Name: "patch:web"}))
		refused(t, job.ID.String(), "patch:web")
	})
	t.Run("an OpenTofu run whose project name cannot be a subject", func(t *testing.T) {
		var project models.Project
		if err := f.db.First(&project, "id = ?", f.projectA).Error; err != nil {
			t.Fatal(err)
		}
		name := "bad:" + project.Name
		if err := f.db.Model(&models.Project{}).Where("id = ?", project.ID).Update("name", name).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Model(&models.Project{}).Where("id = ?", project.ID).Update("name", project.Name) })
		run := f.seedRun(t, f.runnerA1)
		refused(t, run.ID, name)
	})
}

// TestRunnerIdentity_NoConfigurationNoRefusal pins the other side: an organization that configured
// no identity runs the same jobs as before, whatever their names.
func TestRunnerIdentity_NoConfigurationNoRefusal(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := identityRouter(t, f, false)
	pb := f.seedPlaybook(t, playbookSpec{noVCS: true})
	job := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, Name: "Relaunch: patch:web"}))
	if rec := runnerGet(t, r, "a1", "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts"); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}
