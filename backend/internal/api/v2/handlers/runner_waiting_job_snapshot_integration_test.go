// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// waitingRunFixture launches jobs of one repository playbook and carries them to the bytes a launcher
// receives: captures, claims, artifacts and downloads all go through the runner's routes.
type waitingRunFixture struct {
	*workItemRunnerFixture
	pb   *models.AnsiblePlaybook
	jobs *ansible.JobService
	tmpl *models.AnsibleJobTemplate // runs one job at a time, with a machine credential
	n    int
}

// waitingRunSecret is the password the job's credential gives its artifacts.
const waitingRunSecret = "waiting-run-password"

func setupWaitingRun(t *testing.T) *waitingRunFixture {
	t.Helper()
	f := &waitingRunFixture{workItemRunnerFixture: setupWorkItemRunner(t)}
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.h.cryptoService, f.h.credentialRepo = cs, repository.NewAnsibleCredentialRepository(f.db)
	password, err := cs.Encrypt(waitingRunSecret)
	if err != nil {
		t.Fatal(err)
	}
	cred := models.AnsibleCredential{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "waiting-" + uuid.NewString()[:8],
		Type: models.CredentialTypeMachineSSH, Username: "deploy", Password: password,
	}
	if err := f.db.Create(&cred).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", cred.ID) })
	f.pb = f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	f.jobs = ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db),
		repository.NewProjectRepository(f.db), nil)
	f.jobs.SetInventorySourceRepo(repository.NewAnsibleInventorySourceRepository(f.db))
	f.jobs.SetWorkItems(f.items)
	f.tmpl = &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.projectA, PlaybookID: f.pb.ID, InventoryID: f.inventory, Name: "waiting-" + uuid.NewString()[:8],
		AgentPoolID: &f.poolA, Credentials: []models.AnsibleCredential{cred},
	}
	if err := f.db.Create(f.tmpl).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		jobs := f.db.Model(&models.AnsibleJob{}).Select("id").Where("project_id = ?", f.projectA)
		f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id IN (?)", jobs)
		f.db.Where("project_id = ?", f.projectA).Delete(&models.AnsibleJob{})
		f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.tmpl.ID)
		f.db.Delete(&models.AnsibleJobTemplate{}, "id = ?", f.tmpl.ID)
		f.db.Where("playbook_id = ?", f.pb.ID).Delete(&models.PlaybookSnapshotUpload{})
	})
	return f
}

// markedArchive is a snapshot whose only sign of its revision is a file named marker.
func markedArchive(t *testing.T, marker string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"site.yml", marker} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(name))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func archiveFiles(t *testing.T, data []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("the download is no archive: %v", err)
	}
	var names []string
	for tr := tar.NewReader(gz); ; {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, header.Name)
	}
}

// startCapture gives the capture to a runner and returns the function that completes it with a snapshot
// marked marker, whose commit is marker too.
func (f *waitingRunFixture) startCapture(t *testing.T, id, runner string) (complete func(marker string)) {
	t.Helper()
	item := f.reload(t, id)
	f.onPool(t, &item)
	f.n++
	token := fmt.Sprintf("capture-%d", f.n)
	f.claim(t, runner, id, token)
	return func(marker string) {
		t.Helper()
		path := "/api/v2/runner/jobs/" + id
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path+"/snapshot", bytes.NewReader(markedArchive(t, marker)))
		req.Header.Set("X-Test-Key", token)
		req.Header.Set(runnercontract.HeaderSnapshotCommit, marker)
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("uploading %s: %d %s", marker, rec.Code, rec.Body.String())
		}
		done := JobCompleteRequest{RunnerID: f.keyRunner(runner), Status: "completed", WorkResult: &runnercontract.WorkResult{Commit: marker}}
		if rec := runnerDo(t, f.r, token, http.MethodPost, path+"/complete", done); rec.Code != http.StatusOK {
			t.Fatalf("completing %s: %d %s", marker, rec.Code, rec.Body.String())
		}
	}
}

// publish captures the playbook again and publishes the snapshot marked marker.
func (f *waitingRunFixture) publish(t *testing.T, marker string) {
	t.Helper()
	item, err := f.items.RequestPlaybookSnapshot(t.Context(), f.pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.startCapture(t, item.ID, "a2")(marker)
	if got := f.reloadPlaybook(t, f.pb.ID).CachedCommit; got != marker {
		t.Fatalf("the playbook publishes %q, want %q", got, marker)
	}
}

func (f *waitingRunFixture) prune(t *testing.T) {
	t.Helper()
	pruneSnapshotsOf(t, f.agentPrepFixture, f.store, f.pb.ID)
}

func (f *waitingRunFixture) job(t *testing.T, id uuid.UUID) *models.AnsibleJob {
	t.Helper()
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return &job
}

func (f *waitingRunFixture) launch(t *testing.T) *models.AnsibleJob {
	t.Helper()
	job, err := f.jobs.LaunchFromTemplate(t.Context(), f.tmpl.ID, nil, nil)
	if err != nil {
		t.Fatalf("launching: %v", err)
	}
	return f.job(t, job.ID)
}

func (f *waitingRunFixture) wantHeld(t *testing.T, id uuid.UUID) {
	t.Helper()
	if job := f.job(t, id); job.Status != models.AnsibleJobStatusPending || job.QueuedAt != nil {
		t.Fatalf("the job is %s, queued %v, error %q, want it held", job.Status, job.QueuedAt, job.ErrorMessage)
	}
}

// release runs the release pass and fails unless it queued the job.
func (f *waitingRunFixture) release(t *testing.T, id uuid.UUID) {
	t.Helper()
	f.jobs.ReleaseHeldJobs(t.Context())
	if job := f.job(t, id); job.QueuedAt == nil {
		t.Fatalf("the job is %s, error %q, want it queued", job.Status, job.ErrorMessage)
	}
}

func (f *waitingRunFixture) finish(t *testing.T, id uuid.UUID) {
	t.Helper()
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", id).
		Updates(map[string]any{"status": models.AnsibleJobStatusSuccessful, "finished_at": time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
}

// claimJob gives the queued job to runner a1 and returns the name of its job token.
func (f *waitingRunFixture) claimJob(t *testing.T, id uuid.UUID) string {
	t.Helper()
	f.n++
	token := fmt.Sprintf("job-%d", f.n)
	f.claim(t, "a1", id.String(), token)
	return token
}

// refreshedInventory gives the inventory a source that a launch syncs first, which holds the job.
func (f *waitingRunFixture) refreshedInventory(t *testing.T) uuid.UUID {
	t.Helper()
	source := models.AnsibleInventorySource{
		ID: uuid.New(), InventoryID: f.inventory, Name: "waiting-" + uuid.NewString()[:8], Type: models.InventorySourceTypeCustom,
		Enabled: true, UpdateOnLaunch: true, Status: models.InventorySourceStatusNeverSynced,
	}
	if err := f.db.Create(&source).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleInventorySource{}, "id = ?", source.ID) })
	return source.ID
}

const waitingRunCapabilities = runnercontract.CapabilityPlaybookSnapshot + "," + runnercontract.CapabilityVerifiedPlaybookSnapshot

func (f *waitingRunFixture) artifacts(t *testing.T, token string, id uuid.UUID) *httptest.ResponseRecorder {
	t.Helper()
	return runnerDoAnnouncing(t, f.r, token, "/api/v2/runner/jobs/"+id.String()+"/artifacts", waitingRunCapabilities)
}

func (f *waitingRunFixture) download(t *testing.T, token string, id uuid.UUID, validator string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runner/jobs/"+id.String()+"/playbook-snapshot", nil)
	req.Header.Set("X-Test-Key", token)
	req.Header.Set(runnercontract.CapabilitiesHeader, waitingRunCapabilities)
	req.Header.Set("If-Match", validator)
	rec := httptest.NewRecorder()
	f.r.ServeHTTP(rec, req)
	return rec
}

// source reads the job's artifacts, which must carry its credential, and returns the snapshot they name.
func (f *waitingRunFixture) source(t *testing.T, token string, id uuid.UUID) runnercontract.PlaybookSource {
	t.Helper()
	rec := f.artifacts(t, token, id)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), waitingRunSecret) {
		t.Fatalf("artifacts returned %d %s, want them with the job's credential", rec.Code, rec.Body.String())
	}
	var body struct {
		PlaybookSource runnercontract.PlaybookSource `json:"playbook_source"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.PlaybookSource
}

// wantReceives fails unless the job is given the snapshot marked marker, twice the same.
func (f *waitingRunFixture) wantReceives(t *testing.T, token string, id uuid.UUID, marker string) {
	t.Helper()
	archive := markedArchive(t, marker)
	var validator string
	for i := range 2 {
		source := f.source(t, token, id)
		if source.Commit != marker || source.SHA256 != sha256Hex(archive) {
			t.Fatalf("request %d names commit %q with digest %s, want %s", i+1, source.Commit, source.SHA256, marker)
		}
		if i > 0 && source.Validator != validator {
			t.Errorf("a repeated request returned validator %s, want %s", source.Validator, validator)
		}
		validator = source.Validator
		rec := f.download(t, token, id, validator)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), archive) {
			t.Fatalf("download %d returned %d and %d bytes, want the archive of %s", i+1, rec.Code, rec.Body.Len(), marker)
		}
		if files := archiveFiles(t, rec.Body.Bytes()); !slices.Equal(files, []string{"site.yml", marker}) {
			t.Errorf("the archive holds %v, want the marker %s", files, marker)
		}
	}
}

// wantRerun fails unless the response is the 412 that asks for a new run, without a credential.
func wantRerun(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusPreconditionFailed || !strings.Contains(rec.Body.String(), runnercontract.PlaybookSnapshotRerun) {
		t.Errorf("%s returned %d %q, want 412 with the rerun detail", what, rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), waitingRunSecret) || strings.Contains(rec.Body.String(), `"credential"`) {
		t.Errorf("%s was refused with a credential in its body", what)
	}
}

// A job that waits receives the snapshot it was launched with, whatever is published and cleaned up
// meanwhile (#1616, AC-01, AC-02).
func TestWaitingJob_KeepsItsSnapshot(t *testing.T) {
	t.Run("held behind another job of its template", func(t *testing.T) {
		f := setupWaitingRun(t)
		f.publish(t, "s1")
		active, waiting := f.launch(t), f.launch(t)
		f.wantHeld(t, waiting.ID)
		f.publish(t, "s2")
		f.prune(t)
		f.finish(t, active.ID)
		f.release(t, waiting.ID)
		token := f.claimJob(t, waiting.ID)
		f.wantReceives(t, token, waiting.ID, "s1")
		f.publish(t, "s3")
		f.prune(t)
		f.wantReceives(t, token, waiting.ID, "s1")
	})

	t.Run("held for an inventory refresh", func(t *testing.T) {
		f := setupWaitingRun(t)
		f.publish(t, "s1")
		source := f.refreshedInventory(t)
		waiting := f.launch(t)
		f.publish(t, "s2")
		f.prune(t)
		f.jobs.ReleaseHeldJobs(t.Context())
		f.wantHeld(t, waiting.ID)
		if err := f.db.Model(&models.WorkItem{}).Where("inventory_source_id = ?", source).
			Updates(map[string]any{"status": models.WorkItemStatusCompleted, "finished_at": time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		f.release(t, waiting.ID)
		f.wantReceives(t, f.claimJob(t, waiting.ID), waiting.ID, "s1")
	})

	t.Run("queued for a launcher", func(t *testing.T) {
		f := setupWaitingRun(t)
		f.publish(t, "s1")
		queued := f.launch(t)
		if queued.QueuedAt == nil {
			t.Fatal("the job is held, want it queued")
		}
		f.publish(t, "s2")
		f.prune(t)
		f.wantReceives(t, f.claimJob(t, queued.ID), queued.ID, "s1")
	})
}

// moveSource points the playbook at another source, in one of the four parts a source has.
func (f *waitingRunFixture) moveSource(t *testing.T, part string) {
	t.Helper()
	column, value := "", any("other")
	switch part {
	case "repository":
		column, value = "vcs_repository", "acme/other"
	case "branch":
		column = "vcs_branch"
	case "path":
		column, value = "playbook_path", "other.yml"
	case "connection":
		conn := models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitLab, AccessToken: "glpat-other", AccountName: "other-" + uuid.NewString()[:8]}
		if err := f.db.Create(&conn).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", f.pb.ID).Update("vcs_connection_id", nil)
			f.db.Delete(&models.VCSConnection{}, "id = ?", conn.ID)
		})
		column, value = "vcs_connection_id", conn.ID
	}
	if err := f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", f.pb.ID).Update(column, value).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.First(f.pb, "id = ?", f.pb.ID).Error; err != nil {
		t.Fatal(err)
	}
}

// atSnapshotAdmission runs do once, when a handler reaches the stage.
func atSnapshotAdmission(t *testing.T, stage string, do func()) {
	t.Helper()
	reached := false
	snapshotAdmissionCheckpoint = func(_ context.Context, at string) {
		if at == stage && !reached {
			reached = true
			do()
		}
	}
	t.Cleanup(func() {
		snapshotAdmissionCheckpoint = nil
		if !reached {
			t.Errorf("no handler reached the stage %q", stage)
		}
	})
}

// A claimed job whose playbook was pointed at another source gets neither artifacts nor a snapshot,
// before and after the new source has one, and also when the edit commits between a handout's first check
// and its final admission (#1616, AC-04).
func TestWaitingJob_SourceChanged(t *testing.T) {
	for _, part := range []string{"repository", "connection", "branch", "path"} {
		for _, published := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, new source published %t", part, published), func(t *testing.T) {
				f := setupWaitingRun(t)
				f.publish(t, "s1")
				job := f.launch(t)
				token := f.claimJob(t, job.ID)
				validator := f.source(t, token, job.ID).Validator
				f.moveSource(t, part)
				if published {
					f.publish(t, "s3")
				}
				wantRerun(t, "the artifacts request", f.artifacts(t, token, job.ID))
				wantRerun(t, "the download", f.download(t, token, job.ID, validator))
			})
		}
	}

	for _, stage := range []string{"artifacts", "download"} {
		t.Run("the edit commits during the "+stage+" request", func(t *testing.T) {
			f := setupWaitingRun(t)
			f.publish(t, "s1")
			job := f.launch(t)
			token := f.claimJob(t, job.ID)
			validator := f.source(t, token, job.ID).Validator
			atSnapshotAdmission(t, stage, func() { f.moveSource(t, "branch") })
			if stage == "artifacts" {
				wantRerun(t, "the artifacts request", f.artifacts(t, token, job.ID))
				return
			}
			wantRerun(t, "the download", f.download(t, token, job.ID, validator))
		})
	}
}

// A forced deletion of the playbook takes the playbook's lock before those of its jobs, and so does
// everything else that locks both: while the deletion holds the playbook, a waiting handout or release
// holds no job the deletion will need (#1616, D6).
func TestWaitingJob_LocksThePlaybookBeforeTheJob(t *testing.T) {
	for _, tc := range []struct {
		name string
		// arrange returns the job and the request that locks it.
		arrange func(t *testing.T, f *waitingRunFixture) (uuid.UUID, func() *httptest.ResponseRecorder)
	}{
		{"artifacts", func(t *testing.T, f *waitingRunFixture) (uuid.UUID, func() *httptest.ResponseRecorder) {
			t.Helper()
			id := f.launch(t).ID
			token := f.claimJob(t, id)
			return id, func() *httptest.ResponseRecorder { return f.artifacts(t, token, id) }
		}},
		{"download", func(t *testing.T, f *waitingRunFixture) (uuid.UUID, func() *httptest.ResponseRecorder) {
			t.Helper()
			id := f.launch(t).ID
			token := f.claimJob(t, id)
			validator := f.source(t, token, id).Validator
			return id, func() *httptest.ResponseRecorder { return f.download(t, token, id, validator) }
		}},
		{"release", func(t *testing.T, f *waitingRunFixture) (uuid.UUID, func() *httptest.ResponseRecorder) {
			t.Helper()
			active, held := f.launch(t), f.launch(t)
			f.finish(t, active.ID)
			return held.ID, func() *httptest.ResponseRecorder { f.jobs.ReleaseHeldJobs(t.Context()); return nil }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWaitingRun(t)
			f.publish(t, "s1")
			id, request := tc.arrange(t, f)
			db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			answer := make(chan *httptest.ResponseRecorder, 1)
			var once sync.Once
			if err := db.Callback().Query().After("gorm:query").Register("test:playbook-locked", func(tx *gorm.DB) {
				if tx.Statement.Table != "ansible_playbooks" {
					return
				}
				once.Do(func() {
					var deletion int
					if err := tx.Session(&gorm.Session{NewDB: true}).Raw("SELECT pg_backend_pid()").Scan(&deletion).Error; err != nil {
						t.Error(err)
						return
					}
					go func() { answer <- request() }()
					for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
						var waiting int64
						if err := f.db.Raw("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND ? = ANY(pg_blocking_pids(pid))", deletion).Scan(&waiting).Error; err != nil {
							t.Error(err)
							return
						}
						if waiting > 0 {
							break
						}
						if time.Now().After(deadline) {
							t.Error("the request never waited for the deletion")
							return
						}
					}
					if err := f.db.Transaction(func(probe *gorm.DB) error {
						return probe.Exec("SELECT 1 FROM ansible_jobs WHERE id = ? FOR UPDATE NOWAIT", id).Error
					}); err != nil {
						t.Errorf("the request holds the job's lock while it waits for the playbook's: %v", err)
					}
				})
			}); err != nil {
				t.Fatal(err)
			}
			if err := repository.NewAnsiblePlaybookRepository(db).ForceDelete(f.pb.ID); err != nil {
				t.Errorf("force deleting the playbook: %v", err)
			}
			if rec := <-answer; rec != nil && (rec.Code < 400 || rec.Code >= 500) {
				t.Errorf("the request returned %d %s, want a refusal", rec.Code, rec.Body.String())
			}
		})
	}
}

// A claimed job from before the source was recorded is served while its snapshot is the published one,
// and refused once it is not (#1616, AC-06).
func TestWaitingJob_WithoutARecordedSource(t *testing.T) {
	f := setupWaitingRun(t)
	f.publish(t, "s1")
	job := f.launch(t)
	if err := f.db.Model(job).Update("playbook_snapshot_source", "").Error; err != nil {
		t.Fatal(err)
	}
	token := f.claimJob(t, job.ID)
	f.wantReceives(t, token, job.ID, "s1")
	validator := f.source(t, token, job.ID).Validator
	f.publish(t, "s2")
	wantRerun(t, "the artifacts request", f.artifacts(t, token, job.ID))
	wantRerun(t, "the download", f.download(t, token, job.ID, validator))
}

// pushedRun connects the fixture's playbook to a repository of the provider, turns on Launch on push for its
// template, and returns the webhook fixture with a function that delivers a push.
func (f *waitingRunFixture) pushedRun(t *testing.T, provider models.VCSProvider) (hook *installationWebhookFixture, push func()) {
	t.Helper()
	hook = setupInstallationWebhook(t)
	pushHandler(hook)
	repo := "acme/push-" + uuid.NewString()[:8]
	conn := models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: provider, AccountName: "acme-" + uuid.NewString()[:8]}
	if provider == models.VCSProviderAzureDevOps {
		acceptAzureDevOpsPushes(t, hook)
		verified := time.Now()
		conn.AccountVerifiedAt = &verified
		push = func() {
			t.Helper()
			wantDelivered(t, azureDevOpsPush(t, hook, repo, conn.AccountName, pushedCommit, "/roles/common/tasks/main.yml"))
		}
	} else {
		installation := hook.installation(t)
		conn.InstallationID = strconv.FormatInt(installation, 10)
		push = func() {
			t.Helper()
			wantDelivered(t, githubPush(t, hook, repo, installation, "roles/common/tasks/main.yml"))
		}
	}
	if err := f.db.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", f.pb.ID).Update("vcs_connection_id", nil)
		f.db.Delete(&models.VCSConnection{}, "id = ?", conn.ID)
		f.db.Delete(&models.WebhookEvent{}, "repository = ?", repo)
	})
	if err := f.db.Model(f.pb).Updates(map[string]any{"vcs_connection_id": conn.ID, "vcs_repository": repo, "vcs_branch": "main"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(f.tmpl).Update("launch_on_webhook", true).Error; err != nil {
		t.Fatal(err)
	}
	hook.handler.workItems = f.items
	hook.handler.SetTemplateLauncher(repository.NewAnsibleJobTemplateRepository(f.db), f.jobs)
	return hook, push
}

// secondTemplate adds another template of the playbook that launches on a push.
func (f *waitingRunFixture) secondTemplate(t *testing.T) *models.AnsibleJobTemplate {
	t.Helper()
	tmpl := *f.tmpl
	tmpl.ID, tmpl.Name, tmpl.LaunchOnWebhook = uuid.New(), "second-"+uuid.NewString()[:8], true
	if err := f.db.Omit("Credentials.*").Create(&tmpl).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("template_id = ?", tmpl.ID).Delete(&models.AnsibleJob{})
		f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", tmpl.ID)
		f.db.Delete(&models.AnsibleJobTemplate{}, "id = ?", tmpl.ID)
	})
	return &tmpl
}

// launchedBy returns the template's one job other than the given ones.
func (f *waitingRunFixture) launchedBy(t *testing.T, template uuid.UUID, except ...uuid.UUID) *models.AnsibleJob {
	t.Helper()
	var jobs []models.AnsibleJob
	if err := f.db.Where("template_id = ? AND id NOT IN ?", template, append(except, uuid.Nil)).Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("the push launched %d jobs of template %s, want one", len(jobs), template)
	}
	return &jobs[0]
}

var pushProviders = []models.VCSProvider{models.VCSProviderGitHub, models.VCSProviderAzureDevOps}

// A push launches a job that receives the bytes of the capture the push requested, after another capture was
// published and the cleanup ran, from the provider's delivery to the download (#1616, AC-05).
func TestPushLaunch_ReceivesThePushedSnapshot(t *testing.T) {
	for _, provider := range pushProviders {
		t.Run(string(provider), func(t *testing.T) {
			f := setupWaitingRun(t)
			_, push := f.pushedRun(t, provider)
			f.publish(t, "s0")
			active := f.launch(t)
			push()
			pushed := f.launchedBy(t, f.tmpl.ID, active.ID)
			f.startCapture(t, pushed.PlaybookCaptureWorkItemID, "a2")(pushedCommit)
			f.publish(t, "s2")
			f.prune(t)
			f.finish(t, active.ID)
			f.release(t, pushed.ID)
			token := f.claimJob(t, pushed.ID)
			f.wantReceives(t, token, pushed.ID, pushedCommit)
			f.publish(t, "s3")
			f.prune(t)
			f.wantReceives(t, token, pushed.ID, pushedCommit)
		})
	}
}

// The push's capture can finish, and another one publish a later commit, before the delivery launches its
// templates. Every template of the delivery still receives the push's own commit. When the cleanup has taken
// that snapshot too, their jobs fail and say to start a new run: none runs another commit (#1616, AC-05).
func TestPushLaunch_AfterItsCaptureFinished(t *testing.T) {
	for _, provider := range pushProviders {
		for _, cleaned := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, cleaned up %t", provider, cleaned), func(t *testing.T) {
				f := setupWaitingRun(t)
				hook, push := f.pushedRun(t, provider)
				second := f.secondTemplate(t)
				f.publish(t, "s0")
				var requested string
				hook.handler.playbookCaptureRequested = func(capture *models.WorkItem) {
					requested = capture.ID
					f.startCapture(t, capture.ID, "a2")(pushedCommit)
					f.publish(t, "later")
					if cleaned {
						f.prune(t)
					}
				}
				push()
				jobs := []*models.AnsibleJob{f.launchedBy(t, f.tmpl.ID), f.launchedBy(t, second.ID)}
				for _, job := range jobs {
					if job.PlaybookCaptureWorkItemID != requested {
						t.Errorf("a job names capture %q, want the push's %q", job.PlaybookCaptureWorkItemID, requested)
					}
				}
				if cleaned {
					f.jobs.ReleaseHeldJobs(t.Context())
					for _, job := range jobs {
						if got := f.job(t, job.ID); got.Status != models.AnsibleJobStatusFailed || got.ErrorMessage != runnercontract.PlaybookSnapshotRerun {
							t.Errorf("the job is %s, %q; want it failed with the message to start a new run", got.Status, got.ErrorMessage)
						}
					}
					return
				}
				f.publish(t, "last")
				f.prune(t)
				for _, job := range jobs {
					f.release(t, job.ID)
					f.wantReceives(t, f.claimJob(t, job.ID), job.ID, pushedCommit)
				}
			})
		}
	}
}

// A job launched without a usable snapshot receives what its own capture stored, whatever another capture
// publishes before or after (#1616, AC-05).
func TestCaptureJob_RunsItsOwnCapture(t *testing.T) {
	for _, mode := range []string{models.PlaybookSourceModeCached, models.PlaybookSourceModeFresh} {
		setup := func(t *testing.T) *waitingRunFixture {
			t.Helper()
			f := setupWaitingRun(t)
			if mode == models.PlaybookSourceModeFresh {
				f.publish(t, "c0") // a fresh playbook captures although it has a snapshot
			}
			f.setMode(t, mode)
			return f
		}

		t.Run(mode+", another capture publishes after", func(t *testing.T) {
			f := setup(t)
			job := f.launch(t)
			f.startCapture(t, job.PlaybookCaptureWorkItemID, "a1")("c1")
			f.release(t, job.ID)
			f.publish(t, "c2")
			f.prune(t)
			f.wantReceives(t, f.claimJob(t, job.ID), job.ID, "c1")
		})

		t.Run(mode+", another capture publishes first", func(t *testing.T) {
			f := setup(t)
			active := f.launch(t)
			f.startCapture(t, active.PlaybookCaptureWorkItemID, "a1")("c-active")
			f.release(t, active.ID)
			f.setMode(t, models.PlaybookSourceModeFresh)
			job := f.launch(t)
			complete := f.startCapture(t, job.PlaybookCaptureWorkItemID, "a1")
			f.publish(t, "c2")
			complete("c1")
			if got := f.reloadPlaybook(t, f.pb.ID).CachedCommit; got != "c2" {
				t.Fatalf("the playbook publishes %q, want the later capture's", got)
			}
			f.prune(t)
			f.jobs.ReleaseHeldJobs(t.Context())
			f.wantHeld(t, job.ID)
			f.finish(t, active.ID)
			f.release(t, job.ID)
			f.wantReceives(t, f.claimJob(t, job.ID), job.ID, "c1")
		})
	}
}

func (f *waitingRunFixture) setMode(t *testing.T, mode string) {
	t.Helper()
	if err := f.db.Model(f.pb).Update("source_mode", mode).Error; err != nil {
		t.Fatal(err)
	}
}

// launchDirect launches the playbook without a template.
func (f *waitingRunFixture) launchDirect(t *testing.T) *models.AnsibleJob {
	t.Helper()
	job, err := f.jobs.LaunchJob(t.Context(), ansible.LaunchJobInput{
		ProjectID: f.projectA, PlaybookID: f.pb.ID, InventoryID: f.inventory, AgentPoolID: &f.poolA,
		CredentialIDs: []uuid.UUID{f.tmpl.Credentials[0].ID},
	})
	if err != nil {
		t.Fatalf("launching: %v", err)
	}
	return f.job(t, job.ID)
}

// A playbook with waiting jobs is not deleted normally. A forced delete cancels them, and the token of a
// job that was running gets nothing more. A deleted project takes its jobs and snapshots with it
// (#1616, AC-07).
func TestPlaybookDelete_WithWaitingJobs(t *testing.T) {
	t.Run("playbook", func(t *testing.T) {
		f := setupWaitingRun(t)
		playbooks := repository.NewAnsiblePlaybookRepository(f.db)
		f.publish(t, "s1")
		claimed := f.launchDirect(t)
		token := f.claimJob(t, claimed.ID)
		f.refreshedInventory(t)
		held := f.launchDirect(t)
		f.wantHeld(t, held.ID)
		if held.PlaybookSnapshotUploadID == nil {
			t.Fatal("the held job is not bound to the published snapshot")
		}
		f.wantReceives(t, token, claimed.ID, "s1")
		validator := f.source(t, token, claimed.ID).Validator

		var inUse *repository.PlaybookInUseError
		if err := playbooks.Delete(f.pb.ID); !errors.As(err, &inUse) || inUse.UnfinishedJobs != 2 {
			t.Fatalf("a normal delete returned %v, want it refused for the two unfinished jobs", err)
		}
		f.wantReceives(t, token, claimed.ID, "s1")

		if err := playbooks.ForceDelete(f.pb.ID); err != nil {
			t.Fatal(err)
		}
		for _, id := range []uuid.UUID{held.ID, claimed.ID} {
			if job := f.job(t, id); job.Status != models.AnsibleJobStatusCanceled || job.PlaybookID != nil {
				t.Errorf("after the forced delete a job is %s with playbook %v, want it canceled without one", job.Status, job.PlaybookID)
			}
		}
		for what, rec := range map[string]*httptest.ResponseRecorder{
			"the artifacts request": f.artifacts(t, token, claimed.ID), "the download": f.download(t, token, claimed.ID, validator),
		} {
			if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), waitingRunSecret) {
				t.Errorf("%s after the forced delete returned %d %q, want 403 without a credential", what, rec.Code, rec.Body.String())
			}
		}
		f.jobs.ReleaseHeldJobs(t.Context())
		if job := f.job(t, held.ID); job.QueuedAt != nil {
			t.Error("a release queued the canceled job")
		}
	})

	t.Run("project", func(t *testing.T) {
		f := setupWaitingRun(t)
		f.publish(t, "s1")
		f.refreshedInventory(t)
		held := f.launch(t)
		f.wantHeld(t, held.ID)
		if held.PlaybookSnapshotUploadID == nil {
			t.Fatal("the held job is not bound to the published snapshot")
		}
		key := ansible.PlaybookCaptureKey(f.pb.ID, *held.PlaybookSnapshotUploadID)
		if err := storage.Probe(t.Context(), f.store, key); err != nil {
			t.Fatal(err)
		}
		projects := repository.NewProjectRepository(f.db)
		if err := projects.Delete(f.projectA); err != nil {
			t.Fatal(err)
		}
		var jobs int64
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", held.ID).Count(&jobs).Error; err != nil || jobs != 0 {
			t.Errorf("%d job row(s) are left, %v, want none", jobs, err)
		}
		disposePlaybookPrefix(t, f.db, f.store, models.PlaybookStoragePrefix(f.pb.ID))
		if err := storage.Probe(t.Context(), f.store, key); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("the snapshot is still stored: %v", err)
		}
	})
}

// A bound snapshot whose object is missing or differs from its upload answers the storage failure, and
// never the published snapshot (#1616, AC-08).
func TestBoundSnapshot_UnreadableObject(t *testing.T) {
	f := setupWaitingRun(t)
	f.publish(t, "s1")
	job := f.launch(t)
	token := f.claimJob(t, job.ID)
	f.publish(t, "s2")
	f.prune(t)
	f.wantReceives(t, token, job.ID, "s1")
	validator := f.source(t, token, job.ID).Validator
	key := ansible.PlaybookCaptureKey(f.pb.ID, *job.PlaybookSnapshotUploadID)

	wantStorageFailure := func(what string, status int, detail string) {
		t.Helper()
		rec := f.download(t, token, job.ID, validator)
		if rec.Code != status || !strings.Contains(rec.Body.String(), detail) || bytes.Contains(rec.Body.Bytes(), markedArchive(t, "s2")) {
			t.Errorf("the download of a %s object returned %d %q, want %d with detail %q", what, rec.Code, rec.Body.String(), status, detail)
		}
	}
	if err := f.store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	wantStorageFailure("missing", http.StatusConflict, "Sync the playbook, then start a new job.")
	if err := f.store.Put(t.Context(), key, markedArchive(t, "s2")); err != nil {
		t.Fatal(err)
	}
	wantStorageFailure("replaced", http.StatusInternalServerError, "")
	if source := f.source(t, token, job.ID); source.Commit != "s1" || source.Validator != validator {
		t.Errorf("the job is now given %+v, want its own snapshot still named", source)
	}
}
