// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"errors"
	"net/http"
	"strings"
	"testing"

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
		readable   bool
	}{
		"output index write error":   {raw: `{"version":4,"outputs":{"region":{"value":"west","type":"string"}},"resources":[]}`, indexTable: "state_version_outputs", readable: true},
		"resource index write error": {raw: `{"version":4,"outputs":{},"resources":[{"mode":"managed","type":"terraform_data","name":"example"}]}`, indexTable: "state_version_resources", readable: true},
		"state beyond the profile":   {raw: `{"version":4,"outputs":{"region":{"value":"` + strings.Repeat("x", 16<<20) + `","type":"string"}},"resources":[]}`, profile: true, readable: true},
		"state object missing":       {missing: true},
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
			if !tc.missing {
				if err := f.store.Put(t.Context(), v.ObjectKey(), []byte(tc.raw)); err != nil {
					t.Fatal(err)
				}
			}

			current := "/workspaces/" + f.workspace.ID + "/current-state-version"
			code, body := f.call(t, f.owner.ID, http.MethodGet, current, "")
			if !tc.readable {
				if code != http.StatusServiceUnavailable {
					t.Errorf("current state version whose object cannot be read: want 503, got %d: %s", code, body)
				}
				return
			}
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
				if code, body := f.call(t, f.owner.ID, http.MethodGet, "/state-versions/"+v.ID+"/download", ""); code != http.StatusOK || string(body) != tc.raw {
					t.Errorf("download: want the stored state, got %d", code)
				}
			}
		})
	}
}
