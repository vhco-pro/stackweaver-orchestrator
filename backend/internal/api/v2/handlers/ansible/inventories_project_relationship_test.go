// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestInventoryResponseCarriesProject pins #1340 at the response: the project relationship is always
// present, naming the project of a project-scoped inventory and null for one without a project, so a
// client can tell that from an API that does not report it.
func TestInventoryResponseCarriesProject(t *testing.T) {
	project := uuid.New()
	for name, tc := range map[string]struct {
		projectID *uuid.UUID
		want      string
	}{
		"project-scoped":  {&project, `{"data":{"id":"` + project.String() + `","type":"projects"}}`},
		"without project": {nil, `{"data":null}`},
	} {
		t.Run(name, func(t *testing.T) {
			inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: uuid.New(), ProjectID: tc.projectID, Name: "i", Type: models.InventoryTypeStatic}
			body, err := json.Marshal(formatInventoryResponse(inv))
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Relationships map[string]json.RawMessage `json:"relationships"`
			}
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			got, ok := doc.Relationships["project"]
			if !ok {
				t.Fatalf("relationships = %s, want a project member", body)
			}
			if string(got) != tc.want {
				t.Errorf("project = %s, want %s", got, tc.want)
			}
		})
	}
}
