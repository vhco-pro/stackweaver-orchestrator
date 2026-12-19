// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job launch's job-type decides whether the play changes its hosts (#1376), so the launch takes
// only the types it knows. It used to read any other value as run: a dry run asked for as "Check"
// or "dry-run" changed servers.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped by the
// shared neighbour fixture. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestJobLaunchJobType'

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestJobLaunchJobType_KnownTypesAreStored(t *testing.T) {
	f := setupNeighbourScope(t)
	orgJobs, _ := f.launchWrites()
	for sent, want := range map[string]models.AnsibleJobType{
		"run":    models.AnsibleJobTypeRun,
		"check":  models.AnsibleJobTypeCheck,
		"syntax": models.AnsibleJobTypeSyntax,
		"":       models.AnsibleJobTypeRun,
	} {
		t.Run("job-type "+sent, func(t *testing.T) {
			attrs := neighbourName()
			if sent != "" {
				attrs["job-type"] = sent
			}
			code, body := f.call(t, http.MethodPost, orgJobs, neighbourDocument(t, "ansible-jobs", attrs, f.own("", ""), nil))
			created := createdResource(t, code, body)
			var stored models.AnsibleJob
			if err := f.db.Select("job_type").First(&stored, "id = ?", created.ID).Error; err != nil {
				t.Fatalf("reading the launched job: %v", err)
			}
			if stored.JobType != want {
				t.Errorf("the job was stored as %q, want %q", stored.JobType, want)
			}
		})
	}
}

func TestJobLaunchJobType_UnknownTypeIsRefused(t *testing.T) {
	f := setupNeighbourScope(t)
	orgJobs, _ := f.launchWrites()
	for _, sent := range []string{"Check", "dry-run", "adhoc"} {
		t.Run("job-type "+sent, func(t *testing.T) {
			attrs := neighbourName()
			attrs["job-type"] = sent
			code, body := f.call(t, http.MethodPost, orgJobs, neighbourDocument(t, "ansible-jobs", attrs, f.own("", ""), nil))
			if code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%s)", code, body)
			}
			if !strings.Contains(string(body), "job-type") || !strings.Contains(string(body), sent) {
				t.Errorf("the refusal %s does not name the attribute and the value sent", body)
			}
			var n int64
			if err := f.db.Model(&models.AnsibleJob{}).Where("name = ?", attrs["name"]).Count(&n).Error; err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Errorf("a refused launch stored %d job(s), want none", n)
			}
		})
	}
}
