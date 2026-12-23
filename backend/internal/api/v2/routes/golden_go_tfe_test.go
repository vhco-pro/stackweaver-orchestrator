// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/go-tfe"
	"github.com/hashicorp/jsonapi"
)

// go-tfe reads the two run task resources through private structs, because its JSON:API library cannot
// decode a slice of a named string type such as the exported structs' Stages. These mirror them.
type (
	goTFERunTask struct {
		ID          string         `jsonapi:"primary,tasks"`
		Name        string         `jsonapi:"attr,name"`
		URL         string         `jsonapi:"attr,url"`
		Description string         `jsonapi:"attr,description"`
		Category    string         `jsonapi:"attr,category"`
		HMACKey     *string        `jsonapi:"attr,hmac-key,omitempty"`
		Enabled     bool           `jsonapi:"attr,enabled"`
		RawGlobal   map[string]any `jsonapi:"attr,global-configuration,omitempty"`

		Organization      *tfe.Organization        `jsonapi:"relation,organization"`
		WorkspaceRunTasks []*goTFEWorkspaceRunTask `jsonapi:"relation,workspace-tasks"`
	}
	goTFEWorkspaceRunTask struct {
		ID               string                   `jsonapi:"primary,workspace-tasks"`
		EnforcementLevel tfe.TaskEnforcementLevel `jsonapi:"attr,enforcement-level"`
		Stage            tfe.Stage                `jsonapi:"attr,stage"`
		Stages           []string                 `jsonapi:"attr,stages"`

		RunTask   *tfe.RunTask   `jsonapi:"relation,task"`
		Workspace *tfe.Workspace `jsonapi:"relation,workspace"`
	}
)

// goTFETypes are the resource types this API shares with Terraform Enterprise, and the go-tfe struct
// the Terraform CLI and the tfe provider decode each into.
var goTFETypes = map[string]reflect.Type{
	"agent-pools":                 reflect.TypeFor[tfe.AgentPool](),
	"agents":                      reflect.TypeFor[tfe.Agent](),
	"configuration-versions":      reflect.TypeFor[tfe.ConfigurationVersion](),
	"effective-tag-bindings":      reflect.TypeFor[tfe.EffectiveTagBinding](),
	"entitlement-sets":            reflect.TypeFor[tfe.Entitlements](),
	"gcp-oidc-configurations":     reflect.TypeFor[tfe.GCPOIDCConfiguration](),
	"gpg-keys":                    reflect.TypeFor[tfe.GPGKey](),
	"notification-configurations": reflect.TypeFor[tfe.NotificationConfiguration](),
	"organization-memberships":    reflect.TypeFor[tfe.OrganizationMembership](),
	"organizations":               reflect.TypeFor[tfe.Organization](),
	"plans":                       reflect.TypeFor[tfe.Plan](),
	"projects":                    reflect.TypeFor[tfe.Project](),
	"registry-modules":            reflect.TypeFor[tfe.RegistryModule](),
	"registry-providers":          reflect.TypeFor[tfe.RegistryProvider](),
	"run-triggers":                reflect.TypeFor[tfe.RunTrigger](),
	"runs":                        reflect.TypeFor[tfe.Run](),
	"state-version-outputs":       reflect.TypeFor[tfe.StateVersionOutput](),
	"state-versions":              reflect.TypeFor[tfe.StateVersion](),
	"tag-bindings":                reflect.TypeFor[tfe.TagBinding](),
	"tags":                        reflect.TypeFor[tfe.Tag](),
	"task-results":                reflect.TypeFor[tfe.TaskResult](),
	"task-stages":                 reflect.TypeFor[tfe.TaskStage](),
	"tasks":                       reflect.TypeFor[goTFERunTask](),
	"team-projects":               reflect.TypeFor[tfe.TeamProjectAccess](),
	"team-workspaces":             reflect.TypeFor[tfe.TeamAccess](),
	"teams":                       reflect.TypeFor[tfe.Team](),
	"terraform-versions":          reflect.TypeFor[tfe.AdminTerraformVersion](),
	"users":                       reflect.TypeFor[tfe.User](),
	"vars":                        reflect.TypeFor[tfe.Variable](),
	"varsets":                     reflect.TypeFor[tfe.VariableSet](),
	"workspace-tasks":             reflect.TypeFor[goTFEWorkspaceRunTask](),
	"workspaces":                  reflect.TypeFor[tfe.Workspace](),
}

// TestGoldenResponsesDecodeWithGoTFE decodes every recorded answer that holds a Terraform Enterprise
// resource with go-tfe. An attribute of another JSON type than go-tfe declares makes the whole call
// fail in the Terraform CLI and the provider, however right the rest is.
func TestGoldenResponsesDecodeWithGoTFE(t *testing.T) {
	decoded := map[string]bool{}
	for _, pattern := range []string{"*.json", "writes/*.json"} {
		files, err := filepath.Glob(filepath.Join("testdata", "golden", pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.Contains(filepath.Base(file), "_api_v2_ansible_") {
				continue // native routes, whose variables belong to a job template rather than a workspace
			}
			body, resourceType, many := recordedResource(t, file)
			target, shared := goTFETypes[resourceType]
			if !shared {
				continue
			}
			decoded[resourceType] = true
			t.Run(filepath.Base(file), func(t *testing.T) {
				var err error
				if many {
					_, err = jsonapi.UnmarshalManyPayload(bytes.NewReader(body), reflect.PointerTo(target))
				} else {
					err = jsonapi.UnmarshalPayload(bytes.NewReader(body), reflect.New(target).Interface())
				}
				if err != nil {
					t.Errorf("go-tfe cannot decode this %s answer into %s: %v", resourceType, target, err)
				}
			})
		}
	}
	if len(decoded) < 20 {
		t.Errorf("only %d resource types were decoded, so the recordings are not being read", len(decoded))
	}
}

// recordedResource is a recorded answer as the API sends it, with the type of its primary resource,
// or no type when it holds none.
func recordedResource(t *testing.T, file string) (body []byte, resourceType string, many bool) {
	t.Helper()
	raw, err := os.ReadFile(file) //nolint:gosec // a recording under testdata
	if err != nil {
		t.Fatal(err)
	}
	// The recorder replaces a value that differs per run by a placeholder of its kind.
	raw = bytes.ReplaceAll(raw, []byte(`"\u003ctimestamp\u003e"`), []byte(`"2026-01-02T03:04:05Z"`))
	raw = bytes.ReplaceAll(raw, []byte(`"\u003cnumber\u003e"`), []byte(`1`))
	raw = bytes.ReplaceAll(raw, []byte(`"\u003cinteger\u003e"`), []byte(`1`))
	var recording struct{ Body, Response json.RawMessage }
	if json.Unmarshal(raw, &recording) != nil {
		return nil, "", false // a list, such as the route manifest
	}
	body = recording.Body
	if body == nil {
		body = recording.Response
	}
	type resource struct{ Type string }
	var one struct{ Data resource }
	var list struct{ Data []resource }
	switch {
	case json.Unmarshal(body, &one) == nil:
		return body, one.Data.Type, false
	case json.Unmarshal(body, &list) == nil && len(list.Data) > 0:
		return body, list.Data[0].Type, true
	}
	return nil, "", false
}
