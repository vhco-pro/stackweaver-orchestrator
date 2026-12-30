// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// A complete list applies each resource's paths; an incomplete one matches everything, because the
// files it leaves out are unknown (AC-08).
func TestPathRules(t *testing.T) {
	workspace := func(dir string, triggers bool) func(Files) bool {
		return func(f Files) bool {
			return WorkspaceAffected(&models.Workspace{WorkingDirectory: dir, FileTriggersEnabled: triggers}, f)
		}
	}
	complete := func(paths ...string) Files { return Files{Paths: paths, Complete: true} }

	tests := []struct {
		name     string
		affected func(Files) bool
		files    Files
		want     bool
	}{
		{"workspace, file in its directory", workspace("infra/prod", true), complete("infra/prod/main.tf"), true},
		{"workspace, Azure DevOps path", workspace("infra/prod", true), complete("/infra/prod/main.tf"), true},
		{"workspace, file elsewhere", workspace("infra/prod", true), complete("infra/production/main.tf"), false},
		{"workspace, no files", workspace("", true), complete(), false},
		{"workspace, file triggers off and no files", workspace("infra", false), complete(), true},
		{"workspace, incomplete list elsewhere", workspace("infra/prod", true), Files{Paths: []string{"docs/a.md"}}, true},
		{"workspace, no list", workspace("infra/prod", true), Files{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.affected(tt.files); got != tt.want {
				t.Errorf("affected by %+v = %v, want %v", tt.files, got, tt.want)
			}
		})
	}
}

func TestWorkspacePathPreservesCharacters(t *testing.T) {
	for _, test := range []struct {
		rule, path string
		want       bool
	}{
		{"infra/é.tf", "infra/é.tf", true},
		{"infra/é.tf", "infra/e.tf", false},
		{"infra/main.tf", " infra/main.tf", false},
		{"infra/main.tf", "infra/main.tf ", false},
		{"infra/ main .tf", "infra/ main .tf", true},
		{"infra/**/*.tf", "infra/multi\nline/main.tf", true},
	} {
		t.Run(test.path, func(t *testing.T) {
			ws := &models.Workspace{FileTriggersEnabled: true, TriggerPatterns: fmt.Sprintf("[%q]", test.rule)}
			if got := WorkspaceAffected(ws, Files{Complete: true, Paths: []string{test.path}}); got != test.want {
				t.Errorf("pattern %q matches %q = %t, want %t", test.rule, test.path, got, test.want)
			}
		})
	}
}

func TestAnsiblePathRules(t *testing.T) {
	for _, test := range []struct {
		path, changed string
		want          bool
	}{
		{"inventory.yml", "notinventory.yml", false},
		{"inventory.yml", "dir/inventory.yml", false},
		{"./inventory.yml", "/inventory.yml", true},
		{"/inventory.yml", "./inventory.yml", true},
		{"inventory/", "inventory/hosts.yml", true},
		{"inventory/", "inventory-other/hosts.yml", false},
		{"inventory.yml", "inventory.yml ", false},
	} {
		inventory := &models.AnsibleInventory{InventoryPath: test.path}
		if got := InventoryAffected(inventory, Files{Complete: true, Paths: []string{test.changed}}); got != test.want {
			t.Errorf("inventory %q matches %q = %t, want %t", test.path, test.changed, got, test.want)
		}
	}
	for _, path := range []string{"playbooks/site.yml", "/playbooks/site.yml", "//playbooks/site.yml", "playbooks/./site.yml", "dir/../playbooks/site.yml"} {
		t.Run(path, func(t *testing.T) {
			playbook := &models.AnsiblePlaybook{PlaybookPath: path}
			if !PlaybookAffected(playbook, Files{Complete: true, Paths: []string{"playbooks/vars.yml"}}) ||
				PlaybookAffected(playbook, Files{Complete: true, Paths: []string{"playbooks-other/site.yml"}}) {
				t.Error("the playbook rule did not match exactly its directory")
			}
		})
	}
}

func TestNeedsFileList(t *testing.T) {
	for _, test := range []struct {
		name     string
		resource any
		want     bool
	}{
		{"disabled", &models.Workspace{WorkingDirectory: "infra"}, false},
		{"root", &models.Workspace{FileTriggersEnabled: true, WorkingDirectory: "/"}, false},
		{"patterns", &models.Workspace{FileTriggersEnabled: true, TriggerPatterns: `["*.tf"]`}, true},
		{"directory", &models.Workspace{FileTriggersEnabled: true, WorkingDirectory: "infra"}, true},
		{"prefix", &models.Workspace{FileTriggersEnabled: true, TriggerPrefixes: `["infra"]`}, true},
		{"root prefix", &models.Workspace{FileTriggersEnabled: true, TriggerPrefixes: `["infra", "/"]`}, false},
		{"no inventory file", &models.AnsibleInventory{}, false},
		{"inventory file", &models.AnsibleInventory{InventoryPath: "hosts.yml"}, true},
		{"root playbook", &models.AnsiblePlaybook{PlaybookPath: "site.yml"}, false},
		{"directory playbook", &models.AnsiblePlaybook{PlaybookPath: "ansible/site.yml"}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := NeedsFileList(test.resource); got != test.want {
				t.Errorf("NeedsFileList = %t, want %t", got, test.want)
			}
		})
	}
}

// A workspace with a tool matches by its prepare directory, because the generated working directory
// never appears in a commit (D10).
func TestPreparedWorkspacePathRules(t *testing.T) {
	const generated = "cdktf.out/stacks/network"
	for _, test := range []struct {
		name, prepare, prefixes, patterns, changed string
		want                                       bool
	}{
		{"file in the prepare directory", "infra", "", "", "infra/main.ts", true},
		{"file beside it", "infra", "", "", "infrastructure/main.ts", false},
		{"the generated directory does not count", "infra", "", "", generated + "/cdk.tf.json", false},
		{"the root matches every change", "", "", "", "docs/a.md", true},
		{"a dot is the root", ".", "", "", "docs/a.md", true},
		{"the root with a prefix matches the prefix", "", `["stacks"]`, "", "stacks/main.ts", true},
		{"the root with a prefix matches nothing else", ".", `["stacks"]`, "", "docs/a.md", false},
		{"a prefix adds to the prepare directory", "infra", `["shared"]`, "", "shared/a.ts", true},
		{"patterns win over the directory", "infra", "", `["*.json"]`, "infra/main.ts", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ws := &models.Workspace{
				FileTriggersEnabled: true, WorkingDirectory: generated, PreparationTool: "cdk-terrain",
				PreparationDirectory: test.prepare, TriggerPrefixes: test.prefixes, TriggerPatterns: test.patterns,
			}
			if got := WorkspaceAffected(ws, Files{Complete: true, Paths: []string{test.changed}}); got != test.want {
				t.Errorf("affected by %q = %t, want %t", test.changed, got, test.want)
			}
		})
	}
	root := &models.Workspace{FileTriggersEnabled: true, WorkingDirectory: generated, PreparationTool: "cdk-terrain", PreparationDirectory: "."}
	if NeedsFileList(root) {
		t.Error("a root prepare directory without prefixes needs no file list")
	}
	below := &models.Workspace{FileTriggersEnabled: true, PreparationTool: "cdk-terrain", PreparationDirectory: "infra"}
	if !NeedsFileList(below) {
		t.Error("a prepare directory narrows the changes, so its file list is needed")
	}
}

// A workspace moved while its delivery was handled keeps that decision only when no setting that
// decides the match has changed, and the tool settings decide it too (D10).
func TestSameMatchSettings(t *testing.T) {
	image, other := uuid.New(), uuid.New()
	read := models.Workspace{
		VCSBranch: "main", PreparationTool: "cdk-terrain", PreparationCommand: "make", PreparationDirectory: "infra",
		PreparationRunImageID: &image,
	}
	same := read
	copied := image
	same.PreparationRunImageID = &copied
	if !sameMatchSettings(&read, &same) {
		t.Error("equal settings read twice differ")
	}
	for name, change := range map[string]func(*models.Workspace){
		"tool":      func(w *models.Workspace) { w.PreparationTool = "custom" },
		"command":   func(w *models.Workspace) { w.PreparationCommand = "make all" },
		"directory": func(w *models.Workspace) { w.PreparationDirectory = "app" },
		"image":     func(w *models.Workspace) { w.PreparationRunImageID = &other },
		"no image":  func(w *models.Workspace) { w.PreparationRunImageID = nil },
		"branch":    func(w *models.Workspace) { w.VCSBranch = "next" },
	} {
		current := read
		change(&current)
		if sameMatchSettings(&read, &current) {
			t.Errorf("a changed %s keeps the delivery's decision", name)
		}
	}
}
