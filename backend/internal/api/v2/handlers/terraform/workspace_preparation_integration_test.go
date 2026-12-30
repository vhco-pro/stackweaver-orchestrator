// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// An admin of the workspace sets, reads and clears the tool settings; a reader reads them and changes
// nothing; another organization can do neither (D7, AC-06).
func TestWorkspacePreparation(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	f.router.GET("/workspaces/:id/preparation", f.h.GetPreparation)
	f.router.PATCH("/workspaces/:id/preparation", f.h.UpdatePreparation)
	sfx := f.workspaceID[3:11]

	read := &models.User{ID: uuid.New(), ZitadelSubject: "prep-read-" + sfx, Email: "prep-read-" + sfx + "@test.local"}
	plan := &models.User{ID: uuid.New(), ZitadelSubject: "prep-plan-" + sfx, Email: "prep-plan-" + sfx + "@test.local"}
	readers := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "readers-" + sfx}
	planners := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "planners-" + sfx}
	levelRead, levelPlan := "read", "plan"
	other := &models.Organization{ID: uuid.New(), Name: "prep-other-" + sfx}
	own := &models.RunImage{ID: uuid.New(), OrganizationID: f.org.ID, Name: "own-" + sfx, Kind: models.RunImageKindTofu, Image: "registry.example.com/own:1"}
	ansible := &models.RunImage{ID: uuid.New(), OrganizationID: f.org.ID, Name: "ansible-" + sfx, Kind: models.RunImageKindAnsible, Image: "registry.example.com/ansible:1"}
	foreign := &models.RunImage{ID: uuid.New(), OrganizationID: other.ID, Name: "foreign-" + sfx, Kind: models.RunImageKindTofu, Image: "registry.example.com/foreign:1"}
	for _, row := range []any{
		read, plan, readers, planners, other, own, ansible, foreign,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: read.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: plan.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: readers.ID, UserID: read.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: planners.ID, UserID: plan.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: readers.ID, ProjectID: f.project.ID, Access: &levelRead},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: planners.ID, WorkspaceID: f.workspaceID, Access: &levelPlan},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("workspace_id = ?", f.workspaceID).Delete(&models.ConfigurationVersion{})
		f.db.Where("id IN ?", []uuid.UUID{own.ID, ansible.ID, foreign.ID}).Delete(&models.RunImage{})
		for _, team := range []uuid.UUID{readers.ID, planners.ID} {
			f.db.Where("team_id = ?", team).Delete(&models.TeamProjectAccess{})
			f.db.Where("team_id = ?", team).Delete(&models.TeamWorkspaceAccess{})
			f.db.Where("team_id = ?", team).Delete(&models.TeamMember{})
			f.db.Where("id = ?", team).Delete(&models.Team{})
		}
		f.db.Where("user_id IN ?", []uuid.UUID{read.ID, plan.ID}).Delete(&models.OrganizationMember{})
		f.db.Where("id IN ?", []uuid.UUID{read.ID, plan.ID}).Delete(&models.User{})
		f.db.Where("id = ?", other.ID).Delete(&models.Organization{})
	})

	path := "/workspaces/" + f.workspaceID + "/preparation"
	type attributes map[string]any
	get := func(user uuid.UUID) (int, attributes) {
		rec := wsAuthzRecord(t, f, http.MethodGet, path, "", user)
		var doc struct {
			Data struct {
				ID, Type   string
				Attributes attributes
			}
		}
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Data.Type != "workspace-preparation" || doc.Data.ID != f.workspaceID {
				t.Fatalf("resource = %s %s", doc.Data.Type, doc.Data.ID)
			}
		}
		return rec.Code, doc.Data.Attributes
	}
	patch := func(user uuid.UUID, a attributes) (int, string) {
		body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "workspace-preparation", "attributes": a}})
		if err != nil {
			t.Fatal(err)
		}
		rec := wsAuthzRecord(t, f, http.MethodPatch, path, string(body), user)
		return rec.Code, rec.Body.String()
	}
	expect := func(want attributes) {
		t.Helper()
		code, got := get(read.ID)
		if code != http.StatusOK {
			t.Fatalf("reading as a reader = %d", code)
		}
		for key, value := range want {
			if got[key] != value {
				t.Errorf("%s = %v, want %v", key, got[key], value)
			}
		}
	}
	workingDirectory := func(dir string) {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("working_directory", dir).Error; err != nil {
			t.Fatal(err)
		}
	}

	expect(attributes{"tool": "", "command": "", "directory": "", "run-image-id": "", "resolved-command": "", "resolved-image": "", "language": ""})

	set := attributes{"tool": "cdk-terrain", "directory": "./infra/", "command": "make synth", "run-image-id": own.ID.String()}
	if code, body := patch(f.owner.ID, set); code != http.StatusUnprocessableEntity || !strings.Contains(body, "working directory") {
		t.Fatalf("a tool without a working directory = %d %s, want 422 naming the working directory", code, body)
	}
	workingDirectory("infra/cdktf.out/stacks/network")
	if code, body := patch(f.owner.ID, set); code != http.StatusOK {
		t.Fatalf("an admin's change = %d %s", code, body)
	}
	stored := attributes{"tool": "cdk-terrain", "directory": "infra", "command": "make synth", "run-image-id": own.ID.String()}
	expect(stored)
	var events int64
	if err := f.db.Table("audit_logs").Where("resource_type = ? AND action = ? AND details->>'workspace_id' = ?", "workspace", "update", f.workspaceID).Count(&events).Error; err != nil || events != 1 {
		t.Errorf("audit events = %d (%v), want 1", events, err)
	}

	for _, user := range []uuid.UUID{read.ID, plan.ID} {
		if code, _ := patch(user, attributes{"command": "echo"}); code != http.StatusForbidden {
			t.Errorf("a change without admin = %d, want 403", code)
		}
	}
	if code, _ := get(plan.ID); code != http.StatusOK {
		t.Errorf("plan access reads = %d, want 200", code)
	}
	if code, _ := get(f.outsider.ID); code != http.StatusNotFound {
		t.Errorf("another organization reads = %d, want 404", code)
	}
	if code, _ := patch(f.outsider.ID, attributes{"command": "echo"}); code != http.StatusNotFound {
		t.Errorf("another organization changes = %d, want 404", code)
	}

	for name, change := range map[string]attributes{
		"an unknown tool":                   {"tool": "nothing"},
		"a directory outside the source":    {"directory": "../up"},
		"a prepare directory in the output": {"directory": "infra/cdktf.out/stacks/network/sub"},
		"custom without a command":          {"tool": "custom", "command": "", "run-image-id": own.ID.String()},
		"custom without an image":           {"tool": "custom", "command": "make", "run-image-id": ""},
		"an Ansible image":                  {"run-image-id": ansible.ID.String()},
		"another organization's image":      {"run-image-id": foreign.ID.String()},
	} {
		code, body := patch(f.owner.ID, change)
		if code != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d %s, want 422", name, code, body)
		}
		if change["tool"] == "custom" {
			var doc struct {
				Errors []struct{ Detail string }
			}
			const want = `"Another tool that generates OpenTofu" needs a command and an image of your own`
			if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc.Errors) != 1 || doc.Errors[0].Detail != want {
				t.Errorf("%s = %s, want one error with detail %q", name, body, want)
			}
		}
	}
	expect(stored)

	// An absent attribute stays as it is.
	if code, body := patch(f.owner.ID, attributes{"command": ""}); code != http.StatusOK {
		t.Fatalf("clearing the command = %d %s", code, body)
	}
	expect(attributes{"tool": "cdk-terrain", "command": "", "directory": "infra", "run-image-id": own.ID.String()})
	if code, body := patch(f.owner.ID, attributes{"run-image-id": nil}); code != http.StatusOK {
		t.Fatalf("clearing the image = %d %s", code, body)
	}
	expect(attributes{"run-image-id": ""})

	// What the last preparation ran.
	cv := &models.ConfigurationVersion{WorkspaceID: f.workspaceID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs"}
	if err := f.db.Create(cv).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.Preparation{
		ConfigurationVersionID: &cv.ID, Tool: "cdk-terrain", Language: "typescript", Command: "npm ci", Image: "node:26-alpine",
	}).Error; err != nil {
		t.Fatal(err)
	}
	expect(attributes{"resolved-command": "npm ci", "resolved-image": "node:26-alpine", "language": "typescript"})

	// Without a tool nothing of the settings is left, and no directory is demanded.
	if code, body := patch(f.owner.ID, attributes{"tool": "", "directory": "infra"}); code != http.StatusOK {
		t.Fatalf("removing the tool = %d %s", code, body)
	}
	expect(attributes{"tool": "", "command": "", "directory": "", "run-image-id": ""})
}
