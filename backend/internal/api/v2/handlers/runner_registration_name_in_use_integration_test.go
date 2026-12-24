// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for a launcher name that is in use: a launcher on another host does not take over
// the name, and with it the jobs, of one that is still there. A restarted launcher keeps its name.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestRegister_ANameInUseIsNotTakenOver(t *testing.T) {
	f := setupAgentPrepFixture(t)
	sfx := uuid.NewString()[:8]
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "name-" + sfx, Email: "name-" + sfx + "@test.local"}
	if err := f.db.Create(owner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", owner.ID).Delete(&models.User{}) })
	key := &models.APIKey{Name: "name-" + sfx, Kind: models.APIKeyKindOrg, KeyHash: "x", KeyPrefix: "tfe-" + sfx[:4], Scopes: models.StringArray{"org:" + f.orgA.String() + ":runner:register"}, OrganizationID: &f.orgA, UserID: &owner.ID, IsAgentToken: true, AgentPoolID: &f.poolA}
	if err := f.db.Create(key).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", key.ID).Delete(&models.APIKey{}) })
	f.keys["reg"] = key
	f.keys["hosted-reg"] = &models.APIKey{ID: uuid.New(), Kind: models.APIKeyKindHosted, Scopes: models.StringArray{apikey.ScopeHostedRegister}}
	r := f.registerRouter(owner.ID)

	for kind, key := range map[string]string{"agent pool": "reg", "hosted": "hosted-reg"} {
		t.Run(kind, func(t *testing.T) {
			name := "name-in-use-" + uuid.NewString()[:8]
			register := func(host string) (*httptest.ResponseRecorder, string) {
				t.Helper()
				rec := runnerDo(t, r, key, http.MethodPost, "/api/v2/runner/register", runnercontract.RegisterRequest{
					AgentPoolID: f.poolA.String(), Name: name, Hostname: host, Engines: []string{"tofu"}, Capabilities: jobTokenCapabilities,
					Hosted: kind == "hosted", HostedGroup: "test-" + sfx,
				})
				var resp runnercontract.RegisterResponse
				_ = json.Unmarshal(rec.Body.Bytes(), &resp)
				return rec, resp.RunnerID
			}
			t.Cleanup(func() {
				var runner models.Runner
				if f.db.First(&runner, "name = ?", name).Error == nil {
					f.db.Where("scopes::text LIKE ?", "%runner:"+runner.ID.String()+":%").Delete(&models.APIKey{})
					f.db.Where("id = ?", runner.ID).Delete(&models.Runner{})
				}
			})
			tokens := func(id string) (keys []uuid.UUID) {
				t.Helper()
				if err := f.db.Model(&models.APIKey{}).Where("scopes::text LIKE ?", "%runner:"+id+":%").Order("id").Pluck("id", &keys).Error; err != nil {
					t.Fatal(err)
				}
				return keys
			}

			first, id := register("host-a")
			if first.Code != http.StatusCreated {
				t.Fatalf("first registration: %d %s", first.Code, first.Body)
			}
			before := tokens(id)
			if rec, _ := register("host-b"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "host-a") || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeLauncherNameInUse {
				t.Errorf("a second host = %d %s, want 409 naming the host that has the name", rec.Code, rec.Body)
			}
			if after := tokens(id); len(before) != 1 || len(after) != 1 || after[0] != before[0] {
				t.Errorf("the first launcher's token changed from %v to %v", before, after)
			}

			// The same host is the launcher itself, back after a crash.
			if rec, again := register("host-a"); rec.Code != http.StatusOK || again != id {
				t.Errorf("a restart = %d, launcher %s, want 200 and %s", rec.Code, again, id)
			}
			// A launcher that has gone quiet, or signed off, leaves its name.
			quiet := time.Now().Add(-time.Minute)
			f.setColumns(t, &models.Runner{}, id, map[string]any{"last_heartbeat_at": quiet})
			if rec, again := register("host-b"); rec.Code != http.StatusOK || again != id {
				t.Errorf("after the first went quiet = %d, launcher %s, want 200 and %s", rec.Code, again, id)
			}
			f.setColumns(t, &models.Runner{}, id, map[string]any{"status": models.RunnerStatusOffline})
			if rec, _ := register("host-c"); rec.Code != http.StatusOK {
				t.Errorf("after the second signed off = %d %s, want 200", rec.Code, rec.Body)
			}
		})
	}
}
