// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"crypto/md5" //nolint:gosec // The TFE state API requires this checksum.
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
)

// An OpenTofu client reads the current state version for the address of the state. A valid state whose
// outputs or resources cannot be stored in the index must keep that address, or the client can never
// read the state again. A caller that asks for the outputs is still refused.
func TestCurrentStateVersionStaysReadableWithoutItsIndex(t *testing.T) {
	for name, tc := range map[string]struct {
		raw        string
		indexTable string
		profile    bool
		missing    bool
	}{
		"output index write error":   {raw: `{"version":4,"outputs":{"region":{"value":"west","type":"string"}},"resources":[]}`, indexTable: "state_version_outputs"},
		"resource index write error": {raw: `{"version":4,"outputs":{},"resources":[{"mode":"managed","type":"terraform_data","name":"example"}]}`, indexTable: "state_version_resources"},
		"state beyond the profile":   {raw: `{"version":4,"outputs":{"region":{"value":"` + strings.Repeat("x", 16<<20) + `","type":"string"}},"resources":[]}`, profile: true},
		"state object missing":       {raw: `{"version":4,"resources":[]}`, missing: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupStateVersionContract(t)
			if tc.indexTable != "" {
				err := f.db.Callback().Create().Before("gorm:create").Register("refuse_index_write", func(tx *gorm.DB) {
					if tx.Statement.Table == tc.indexTable {
						_ = tx.AddError(errors.New("writing the state index"))
					}
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			versions := repository.NewStateVersionRepository(f.db)
			svc := state.NewService(versions, nil, repository.NewWorkspaceRepository(f.db), f.store,
				state.NewMaterializer(repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db), nil), nil)
			if tc.profile {
				capacity, err := state.NewPublicationCapacity(state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1},
					[]runnercontract.PublicationProfile{{Name: runnercontract.PublicationStandard, Qualification: "test"}},
					func(runnercontract.PublicationProfile) bool { return true })
				if err != nil {
					t.Fatal(err)
				}
				svc.SetPublicationCapacity(capacity)
			}
			f.router = stateVersionContractRouterWithService(f.db, f.store, svc)
			v := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1, Size: int64(len(tc.raw)), ResourcesProcessed: new(bool)}
			if err := f.db.Create(v).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.store.Put(t.Context(), v.ObjectKey(), []byte(tc.raw)); err != nil {
				t.Fatal(err)
			}

			current := "/workspaces/" + f.workspace.ID + "/current-state-version"
			if tc.missing {
				key := v.ObjectKey()
				if err := f.store.Delete(t.Context(), key); err != nil {
					t.Fatal(err)
				}
				var logs bytes.Buffer
				logger.InitWithOptions(logger.Options{Output: &logs})
				defer logger.Init("")
				wantMissing := func(method, path, request string) {
					t.Helper()
					logs.Reset()
					code, body := f.call(t, f.owner.ID, method, path, request)
					if code != http.StatusConflict || !strings.Contains(string(body), "The state object is missing. Ask your administrator to restore it from the object storage backup.") ||
						strings.Contains(string(body), key) {
						t.Errorf("%s %s: got %d %s, want 409 with restore guidance and a private storage key", method, path, code, body)
					}
					owner := "Missing state object for workspace " + f.workspace.ID
					if strings.Count(logs.String(), key) != 1 || !strings.Contains(logs.String(), owner) {
						t.Errorf("%s %s log: want one entry for %s with key %q, got %s", method, path, owner, key, logs.String())
					}
				}
				for _, path := range []string{current, current + "?include=outputs", current + "-outputs", current + "-resources", "/state-versions/" + v.ID, "/state-versions/" + v.ID + "/outputs"} {
					wantMissing(http.MethodGet, path, "")
				}
				// The fixture starts with an applying run. Settle it so the state mutation can read the object.
				if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Update("status", models.RunStatusErrored).Error; err != nil {
					t.Fatal(err)
				}
				wantMissing(http.MethodPost, "/workspaces/"+f.workspace.ID+"/state-versions/remove-resource",
					`{"data":{"type":"state-versions","attributes":{"address":"terraform_data.example"}}}`)
				return
			}
			code, body := f.call(t, f.owner.ID, http.MethodGet, current, "")
			if code != http.StatusOK {
				t.Fatalf("current state version: want 200, got %d: %s", code, body)
			}
			doc := decodeStateVersion(t, body)
			if _, ok := doc.Relationships["outputs"]; ok {
				t.Errorf("the version claims an output linkage it does not have: %s", body)
			}
			if !strings.Contains(string(body), `"resources-processed":false`) || !strings.Contains(string(body), "/state-versions/"+v.ID+"/download") {
				t.Errorf("the version must say that it is not processed and name its download: %s", body)
			}
			for _, path := range []string{current + "?include=outputs", current + "-outputs"} {
				if code, body := f.call(t, f.owner.ID, http.MethodGet, path, ""); code != http.StatusServiceUnavailable {
					t.Errorf("%s: want 503, got %d: %s", path, code, body)
				}
			}
			if !tc.profile {
				versionPath := "/state-versions/" + v.ID
				if code, body := f.call(t, f.owner.ID, http.MethodGet, versionPath+"/download", ""); code != http.StatusOK || string(body) != tc.raw {
					t.Errorf("download: want the stored state, got %d", code)
				}
				if code, body := f.call(t, f.owner.ID, http.MethodGet, versionPath+"/outputs", ""); code != http.StatusServiceUnavailable {
					t.Errorf("historical outputs: want 503, got %d: %s", code, body)
				}
				code, body = f.call(t, f.owner.ID, http.MethodGet, versionPath, "")
				if code != http.StatusOK {
					t.Fatalf("historical state version: want 200, got %d: %s", code, body)
				}
				doc = decodeStateVersion(t, body)
				if _, ok := doc.Relationships["outputs"]; ok || doc.Attributes["resources-processed"] != false ||
					!strings.Contains(string(body), versionPath+"/download") {
					t.Errorf("historical metadata must name the download without claiming the index exists: %s", body)
				}
			}
		})
	}
}

// A state that the workspace's profile cannot serve is refused before it becomes the current one.
func TestStateUpload_BeyondTheProfileIsRefused(t *testing.T) {
	for name, ready := range map[string]bool{"profile ready": true, "profile not ready": false} {
		t.Run(name, func(t *testing.T) { testOversizedUpload(t, ready) })
	}
}

func testOversizedUpload(t *testing.T, ready bool) {
	t.Helper()
	f := setupStateVersionContract(t)
	svc := state.NewService(repository.NewStateVersionRepository(f.db), nil, repository.NewWorkspaceRepository(f.db), f.store,
		state.NewMaterializer(repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db), nil), nil)
	capacity, err := state.NewPublicationCapacity(state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1},
		[]runnercontract.PublicationProfile{{Name: runnercontract.PublicationStandard, Qualification: "test"}},
		func(runnercontract.PublicationProfile) bool { return ready })
	if err != nil {
		t.Fatal(err)
	}
	svc.SetPublicationCapacity(capacity)
	f.router = stateVersionContractRouterWithService(f.db, f.store, svc)
	f.lockBy(t, &f.owner.ID)

	raw := `{"version":4,"serial":1,"lineage":"large","outputs":{"region":{"value":"` + strings.Repeat("x", 16<<20) + `","type":"string"}},"resources":[]}`
	sum := md5.Sum([]byte(raw)) //nolint:gosec // The TFE state API requires this checksum.
	doc := fmt.Sprintf(`{"data":{"type":"state-versions","attributes":{"serial":1,"md5":"%x","state":%q}}}`, sum, base64.StdEncoding.EncodeToString([]byte(raw)))
	path := "/workspaces/" + f.workspace.ID + "/state-versions"
	if code, body := f.call(t, f.owner.ID, http.MethodPost, path, doc); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("upload beyond the profile: HTTP %d %.200s, want 413", code, body)
	}
	var versions int64
	if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.workspace.ID).Count(&versions).Error; err != nil {
		t.Fatal(err)
	}
	if versions != 0 {
		t.Errorf("the refused upload left %d versions", versions)
	}
	if code, body := f.call(t, f.owner.ID, http.MethodPost, path, stateDocument(t, 1, "", "")); code != http.StatusCreated {
		t.Errorf("upload within the profile: HTTP %d %s, want 201", code, body)
	}
}
