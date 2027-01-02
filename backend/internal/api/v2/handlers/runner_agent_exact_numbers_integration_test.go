// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The inventory a job receives keeps the exact value of every inventory, group and host variable
// (#1274, AC-04): unsliced and in each slice of a two-slice job, with and without an SSH
// credential. The JSON and INI exports keep them too.
//
// Each inventory_content is decoded with jsonexact, so the test sees the literal the API sent
// rather than a float of it. The variables are seeded by SQL, so the stored literal is the one
// under test whatever the hand-write path does.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under
// a unique name and removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestRunnerJobArtifacts_ExactNumbers

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/jsonexact"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

const exactVariablesJSON = `{"big": 9007199254740993, "ratio": 1.0, "precise": 0.1234567890123456789}`

var exactVariableTexts = map[string]string{"big": "9007199254740993", "ratio": "1.0", "precise": "0.1234567890123456789"}

// exactAt walks a decoded inventory along a dotted path and returns the value there.
func exactAt(inventory map[string]any, path string) (any, bool) {
	var cur any = inventory
	for step := range strings.SplitSeq(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[step]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// wantExactAt checks the three exact values under prefix (a vars or host variables object).
func wantExactAt(t *testing.T, where string, inventory map[string]any, prefix string) {
	t.Helper()
	for key, want := range exactVariableTexts {
		v, _ := exactAt(inventory, prefix+"."+key)
		if n, ok := v.(json.Number); !ok || n.String() != want {
			t.Errorf("%s: %s.%s = %v (%T), want the number %s", where, prefix, key, v, v, want)
		}
	}
}

func TestRunnerJobArtifacts_ExactNumbers(t *testing.T) {
	f := setupAgentPrepFixture(t)
	cryptoService, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("creating the crypto service: %v", err)
	}
	sfx := uuid.NewString()[:8]
	groupName := "web-" + sfx
	now := time.Now()

	// The fixture inventory gets inventory variables, a group with variables and two member hosts,
	// each holding the exact values. The fixture deletes the inventory, which removes its hosts,
	// groups and memberships with it.
	h1, h2, group := uuid.New(), uuid.New(), uuid.New()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE ansible_inventories SET variables = '` + exactVariablesJSON + `'::jsonb WHERE id = ?`, []any{f.inventory}},
		{`INSERT INTO ansible_inventory_groups (id, inventory_id, name, variables, created_at, updated_at)
			VALUES (?, ?, ?, '` + exactVariablesJSON + `'::jsonb, ?, ?)`, []any{group, f.inventory, groupName, now, now}},
		{`INSERT INTO ansible_inventory_hosts (id, inventory_id, name, port, enabled, variables, created_at, updated_at)
			VALUES (?, ?, 'h1', 22, true, '` + exactVariablesJSON + `'::jsonb, ?, ?)`, []any{h1, f.inventory, now, now}},
		{`INSERT INTO ansible_inventory_hosts (id, inventory_id, name, port, enabled, variables, created_at, updated_at)
			VALUES (?, ?, 'h2', 22, true, '` + exactVariablesJSON + `'::jsonb, ?, ?)`, []any{h2, f.inventory, now, now}},
		{
			`INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id) VALUES (?, ?), (?, ?)`,
			[]any{h1, group, h2, group},
		},
	} {
		if err := f.db.Exec(stmt.sql, stmt.args...).Error; err != nil {
			t.Fatalf("seeding the inventory: %v", err)
		}
	}

	password, err := cryptoService.Encrypt("p1")
	if err != nil {
		t.Fatal(err)
	}
	credential := &models.AnsibleCredential{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "exactnum-ssh-" + sfx, Type: models.CredentialTypeMachineSSH,
		Username: "u1", Password: password,
	}
	if err := f.db.Create(credential).Error; err != nil {
		t.Fatalf("seeding the credential: %v", err)
	}
	// Registered before the jobs are seeded, so it runs after their cleanup.
	t.Cleanup(func() { f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{}) })

	inventoryRepo := repository.NewAnsibleInventoryRepository(f.db)
	service := ansible.NewInventoryService(inventoryRepo, repository.NewOrganizationRepository(f.db))
	h := &RunnerAgentHandler{
		db:               f.db,
		ansibleJobRepo:   repository.NewAnsibleJobRepository(f.db),
		inventoryRepo:    inventoryRepo,
		credentialRepo:   repository.NewAnsibleCredentialRepository(f.db),
		cryptoService:    cryptoService,
		inventoryService: service,
	}
	router := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", h.GetJobArtifacts)
	})

	cases := []struct {
		name           string
		sliceNumber    int
		sliceCount     int
		wantHosts      []string
		withCredential bool
	}{
		{"unsliced", 0, 0, []string{"h1", "h2"}, false},
		{"unsliced with a credential", 0, 0, []string{"h1", "h2"}, true},
		{"slice 1 of 2", 1, 2, []string{"h1"}, false},
		{"slice 1 of 2 with a credential", 1, 2, []string{"h1"}, true},
		{"slice 2 of 2", 2, 2, []string{"h2"}, false},
		{"slice 2 of 2 with a credential", 2, 2, []string{"h2"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			job := f.seedJobRow(t, &models.AnsibleJob{
				Status: models.AnsibleJobStatusPending, AgentPoolID: &f.poolA,
				SliceNumber: tc.sliceNumber, SliceCount: tc.sliceCount,
			})
			if tc.withCredential {
				t.Cleanup(func() { f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id = ?", job.ID) })
				if err := f.db.Exec("INSERT INTO ansible_job_credentials (ansible_job_id, ansible_credential_id) VALUES (?, ?)", job.ID, credential.ID).Error; err != nil {
					t.Fatalf("writing the job credential row: %v", err)
				}
			}

			rec := runnerGet(t, router, "a1", "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET artifacts = %d, want 200", rec.Code)
			}
			var doc struct {
				InventoryContent string `json:"inventory_content"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatalf("decoding the artifacts: %v", err)
			}
			var inventory map[string]any
			if err := jsonexact.Unmarshal([]byte(doc.InventoryContent), &inventory); err != nil {
				t.Fatalf("decoding inventory_content: %v", err)
			}

			hostsValue, _ := exactAt(inventory, groupName+".hosts")
			hosts, _ := hostsValue.(map[string]any)
			var got []string
			for name := range hosts {
				got = append(got, name)
			}
			sort.Strings(got)
			if !slices.Equal(got, tc.wantHosts) {
				t.Fatalf("hosts = %v, want %v", got, tc.wantHosts)
			}

			wantExactAt(t, "inventory variables", inventory, "all.vars")
			wantExactAt(t, "group variables", inventory, groupName+".vars")
			for _, host := range tc.wantHosts {
				prefix := groupName + ".hosts." + host
				wantExactAt(t, "host "+host, inventory, prefix)
				// The executor hands the credential to the play, where the inventory's own login wins, so
				// neither key is written into the inventory.
				for _, key := range []string{"ansible_user", "ansible_password"} {
					if value, ok := exactAt(inventory, prefix+"."+key); ok {
						t.Errorf("host %s carries %s %v, which the inventory does not set", host, key, value)
					}
				}
			}
		})
	}

	t.Run("JSON export", func(t *testing.T) {
		exported, err := service.GenerateInventoryJSON(t.Context(), f.inventory)
		if err != nil {
			t.Fatalf("GenerateInventoryJSON: %v", err)
		}
		var inventory map[string]any
		if err := jsonexact.Unmarshal([]byte(exported), &inventory); err != nil {
			t.Fatalf("decoding the export: %v", err)
		}
		wantExactAt(t, "inventory variables", inventory, "all.vars")
		wantExactAt(t, "group variables", inventory, groupName+".vars")
		wantExactAt(t, "host h1", inventory, groupName+".hosts.h1")
		wantExactAt(t, "host h2", inventory, groupName+".hosts.h2")
	})

	t.Run("INI export", func(t *testing.T) {
		exported, err := service.GenerateInventoryINI(t.Context(), f.inventory)
		if err != nil {
			t.Fatalf("GenerateInventoryINI: %v", err)
		}
		sections := map[string][]string{}
		current := ""
		for line := range strings.SplitSeq(exported, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				current = strings.Trim(line, "[]")
				continue
			}
			if line != "" {
				sections[current] = append(sections[current], line)
			}
		}
		wantPairs := []string{"big=9007199254740993", "ratio=1.0"}
		for _, section := range []string{"all:vars", groupName + ":vars"} {
			for _, pair := range wantPairs {
				if !slices.Contains(sections[section], pair) {
					t.Errorf("[%s] holds %q, want the line %s", section, sections[section], pair)
				}
			}
		}
		var h1Line string
		for _, line := range sections[groupName] {
			if strings.HasPrefix(line, "h1 ") {
				h1Line = line
			}
		}
		fields := strings.Fields(h1Line)
		for _, pair := range wantPairs {
			if !slices.Contains(fields, pair) {
				t.Errorf("the h1 host line %q lacks %s", h1Line, pair)
			}
		}
	})
}
