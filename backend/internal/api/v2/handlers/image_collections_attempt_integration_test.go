// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A project's image collections are fixed for an attempt at its first job token (#1600, D2, AC-05 and
// AC-06): the descriptor the token carries, the descriptor of the artifacts and the list the executor
// works from are the attempt's, whatever the project says later.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func (f *agentPrepFixture) setImageCollections(t *testing.T, names ...string) {
	t.Helper()
	p := models.Project{ID: f.projectA, AnsibleImageCollections: append([]string{}, names...)}
	if err := f.db.Model(&p).Select("AnsibleImageCollections").Updates(&p).Error; err != nil {
		t.Fatalf("setting the project's image collections: %v", err)
	}
}

func ansibleArtifacts(t *testing.T, r *gin.Engine, jobID uuid.UUID) (runnercontract.AnsibleArtifacts, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runner/jobs/"+jobID.String()+"/artifacts", nil)
	req.Header.Set("X-Test-Key", "job")
	req.Header.Set(runnerCapabilitiesHeader, runnercontract.CapabilityPlaybookSnapshot)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts: %d %s", rec.Code, rec.Body.String())
	}
	var arts runnercontract.AnsibleArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &arts); err != nil {
		t.Fatal(err)
	}
	return arts, rec.Body.String()
}

func TestImageCollections_FixedForTheAttempt(t *testing.T) {
	f := setupAgentPrepFixture(t)
	t.Cleanup(func() { f.setImageCollections(t) })
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	now := time.Now()
	azure := f.seedNamedCacheEntry(t, store, f.orgA, "collection", "azure.azcollection", "2.7.0", "", []byte("azure 2.7.0"), now)
	general := f.seedNamedCacheEntry(t, store, f.orgA, "collection", "community.general", "9.4.0", "", []byte("general 9.4.0"), now)
	// A Git source and a role are never the named Galaxy collection.
	const commit = "0123456789abcdef0123456789abcdef01234567"
	fork := f.seedNamedCacheEntry(t, store, f.orgA, "git", "https://github.com/example/azure.git", commit, "", []byte("azure fork"), now)
	role := f.seedNamedCacheEntry(t, store, f.orgA, "role", "azure.azcollection", "1.0.0@"+commit, "", []byte("role of the same name"), now)

	pb := f.seedPlaybook(t, playbookSpec{cachedAt: &now, commit: "abc"})
	f.publishFixtureSnapshot(t, pb, store, gzTar(t, map[string]string{"site.yml": "", "collections/requirements.yml": `collections:
  - name: azure.azcollection
    version: 2.7.0
  - name: community.general
    version: 9.4.0
  - name: https://github.com/example/azure.git
    type: git
    version: ` + commit + `
roles:
  - name: azure.azcollection
    version: 1.0.0
`}))
	job := f.seedSnapshotJob(t, pb, f.runnerA1)

	shas := func(entries ...*models.CacheEntry) []string {
		var out []string
		for _, e := range entries {
			out = append(out, e.SHA256)
		}
		slices.Sort(out)
		return out
	}
	withoutAzure, all := shas(general, fork, role), shas(azure, general, fork, role)

	token := func(when string, want []string) {
		t.Helper()
		code, tok := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job")
		if code != http.StatusOK {
			t.Fatalf("%s: mint = %d", when, code)
		}
		if got := descriptorShas(tok.Cache); !slices.Equal(got, want) {
			t.Errorf("%s: the token's descriptor names %v, want %v", when, got, want)
		}
	}
	artifacts := func(when string, want, names []string) string {
		t.Helper()
		arts, body := ansibleArtifacts(t, r, job.ID)
		if got := descriptorShas(arts.Cache); !slices.Equal(got, want) {
			t.Errorf("%s: the artifacts' descriptor names %v, want %v", when, got, want)
		}
		if !slices.Equal(arts.ImageCollections, names) {
			t.Errorf("%s: the artifacts' image collections = %v, want %v", when, arts.ImageCollections, names)
		}
		return body
	}
	newAttempt := func(n int) {
		t.Helper()
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("attempt", n).Error; err != nil {
			t.Fatal(err)
		}
	}

	f.setImageCollections(t, "azure.azcollection")
	token("first token", withoutAzure)
	// The artifacts name the image the launcher reported, for the executor's messages.
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("placement_image", "registry.example/ansible:1").Error; err != nil {
		t.Fatal(err)
	}
	if arts, _ := ansibleArtifacts(t, r, job.ID); arts.JobImage != "registry.example/ansible:1" {
		t.Errorf("the artifacts name the image %q", arts.JobImage)
	}

	// The project changes between the two handoffs of the attempt, and a later token replays it.
	f.setImageCollections(t, "community.general")
	artifacts("after the project's edit", withoutAzure, []string{"azure.azcollection"})
	token("a second token of the attempt", withoutAzure)

	newAttempt(2)
	token("a new attempt", shas(azure, fork, role))
	artifacts("a new attempt", shas(azure, fork, role), []string{"community.general"})

	// Without the setting both descriptors name everything, as before it existed.
	f.setImageCollections(t)
	newAttempt(3)
	token("an empty list", all)
	if body := artifacts("an empty list", all, nil); strings.Contains(body, "image_collections") || strings.Contains(body, "job_image") {
		t.Errorf("the artifacts of a project without the setting mention it: %s", body)
	}
}

// A requirements file the executor hands to ansible-galaxy unfiltered, because the named entry defines
// what another one refers to, keeps that entry in the descriptor too (#1600, D2).
func TestImageCollections_DescriptorOfAnAnchorInUse(t *testing.T) {
	f := setupAgentPrepFixture(t)
	t.Cleanup(func() { f.setImageCollections(t) })
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	now := time.Now()
	azure := f.seedNamedCacheEntry(t, store, f.orgA, "collection", "azure.azcollection", "2.7.0", "", []byte("azure 2.7.0 anchored"), now)
	pb := f.seedPlaybook(t, playbookSpec{cachedAt: &now, commit: "abc"})
	f.publishFixtureSnapshot(t, pb, store, gzTar(t, map[string]string{"site.yml": "", "collections/requirements.yml": `collections:
  - name: azure.azcollection
    version: &v 2.7.0
  - name: community.general
    version: *v
`}))
	job := f.seedSnapshotJob(t, pb, f.runnerA1)
	f.setImageCollections(t, "azure.azcollection")
	code, tok := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job")
	if code != http.StatusOK {
		t.Fatalf("mint = %d", code)
	}
	if got := descriptorShas(tok.Cache); !slices.Equal(got, []string{azure.SHA256}) {
		t.Errorf("the token's descriptor names %v, want %s", got, azure.SHA256)
	}
}

// The artifacts name the image the attempt was placed with, also after an edit of its run image.
func TestImageCollections_NamesThePlacedImage(t *testing.T) {
	f := setupAgentPrepFixture(t)
	t.Cleanup(func() { f.setImageCollections(t) })
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	now := time.Now()
	pb := f.seedPlaybook(t, playbookSpec{cachedAt: &now, commit: "abc"})
	f.publishFixtureSnapshot(t, pb, store, gzTar(t, map[string]string{"site.yml": ""}))
	job := f.seedSnapshotJob(t, pb, f.runnerA1)
	f.setImageCollections(t, "azure.azcollection")

	image := &models.RunImage{ID: uuid.New(), OrganizationID: f.orgA, Name: "placed-" + uuid.NewString()[:8], Kind: models.RunImageKindAnsible, Image: "registry.example/ansible:placed"}
	if err := f.db.Create(image).Error; err != nil {
		t.Fatal(err)
	}
	selectImage := func(id any) {
		t.Helper()
		if err := f.db.Model(&models.Project{}).Where("id = ?", f.projectA).Update("ansible_run_image_id", id).Error; err != nil {
			t.Fatal(err)
		}
	}
	selectImage(image.ID)
	t.Cleanup(func() {
		selectImage(nil)
		f.db.Where("id = ?", image.ID).Delete(&models.RunImage{})
	})
	if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("mint = %d", code)
	}
	if err := f.db.Model(image).Update("image", "registry.example/ansible:edited").Error; err != nil {
		t.Fatal(err)
	}
	if arts, _ := ansibleArtifacts(t, r, job.ID); arts.JobImage != "registry.example/ansible:placed" {
		t.Errorf("the artifacts name the image %q, want the placed one", arts.JobImage)
	}
}
