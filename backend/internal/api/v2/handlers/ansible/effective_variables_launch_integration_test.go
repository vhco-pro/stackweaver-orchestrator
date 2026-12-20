// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
)

// TestEffectiveVariablesMatchALaunch (#1312, AC-05): a template launched without overrides stores
// exactly the typed values the routed HTTP preview's visible winners list (a number stays a number,
// a boolean a boolean), and seals exactly its sensitive winners, whose values the preview hides.
func TestEffectiveVariablesMatchALaunch(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.effectiveVariablesRoute()
	// A playbook without a repository launches without a capture.
	tpl := f.template(t, "launch-match")
	local := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.project.ID, Name: "launch-match-" + f.sfx, PlaybookPath: "site.yml"}
	f.create(t, local, func() { f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", local.ID) })
	if err := f.db.Model(tpl).Update("playbook_id", local.ID).Error; err != nil {
		t.Fatal(err)
	}
	tpl.PlaybookID = local.ID
	// Cleanup runs last first: point the template back before the local playbook goes.
	t.Cleanup(func() { f.db.Model(tpl).Update("playbook_id", f.playbook.ID) })
	if err := f.db.Model(tpl).Update("extra_vars", models.InventoryVariables{"region": "eu-west", "batch": 2, "canary": true}).Error; err != nil {
		t.Fatal(err)
	}
	f.varset(t, "regional", false, false, map[string]string{"region": "us-east", "owner": "ops"})
	f.templateVariable(t, tpl, "db_password", "hunter2", true)

	code, ev, entries := f.preview(t, tpl)
	if code != http.StatusOK || ev["complete"] != true {
		t.Fatalf("preview = %d %v", code, ev)
	}
	visible := map[string]any{}
	var sensitive []string
	for _, e := range entries {
		if e["wins"] != true {
			continue
		}
		name, _ := e["name"].(string)
		if e["sensitive"] == true {
			if e["value"] != nil {
				t.Fatalf("the preview shows the sensitive winner %s: %v", name, e)
			}
			sensitive = append(sensitive, name)
			continue
		}
		visible[name] = e["value"]
	}
	if visible["batch"] != float64(2) || visible["canary"] != true || visible["region"] != "eu-west" {
		t.Fatalf("the preview's typed winners = %v", visible)
	}

	key := []byte("0123456789abcdef0123456789abcdef")
	vars := variable.NewServiceWithTemplateVariables(repository.NewVariableRepository(f.db), repository.NewVariableSetRepository(f.db),
		repository.NewWorkspaceRepository(f.db), repository.NewAnsibleJobTemplateVariableRepository(f.db), key)
	jobs := coreansible.NewJobServiceWithVariables(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db), repository.NewProjectRepository(f.db), vars, nil)
	job, err := jobs.LaunchFromTemplate(context.Background(), tpl.ID, nil, nil)
	if err != nil {
		t.Fatalf("launching from the template: %v", err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleJob{}, "id = ?", job.ID) })

	var raw string
	if err := f.db.Raw("SELECT extra_vars::text FROM ansible_jobs WHERE id = ?", job.ID).Scan(&raw).Error; err != nil {
		t.Fatal(err)
	}
	stored := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatalf("decoding extra_vars: %v", err)
	}
	if !reflect.DeepEqual(stored, visible) {
		t.Errorf("stored extra_vars = %v\npreview winners  = %v", stored, visible)
	}

	var row models.AnsibleJob
	if err := f.db.First(&row, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	cs, err := crypto.NewCryptoService(key)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := coreansible.OpenSecretVars(row.SecretExtraVars, cs.Decrypt)
	if err != nil {
		t.Fatalf("opening the sealed values: %v", err)
	}
	slices.Sort(sensitive)
	if got := slices.Sorted(maps.Keys(opened)); !slices.Equal(got, sensitive) {
		t.Errorf("sealed keys = %v, the preview's sensitive winners = %v", got, sensitive)
	}
	if opened["db_password"] != "hunter2" {
		t.Errorf("the sealed db_password = %v", opened["db_password"])
	}
}
