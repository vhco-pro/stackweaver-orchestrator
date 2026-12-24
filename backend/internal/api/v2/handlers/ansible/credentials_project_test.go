// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// A credential names its project, or null for one of the whole organization, so a client can offer
// the ones the project it works in may use.
func TestCredentialResponseNamesItsProject(t *testing.T) {
	project := uuid.New()
	for want, projectID := range map[string]*uuid.UUID{
		`"project":{"data":{"id":"` + project.String() + `","type":"projects"}}`: &project,
		`"project":{"data":null}`: nil,
	} {
		body, err := json.Marshal(formatCredentialResponse(&models.AnsibleCredential{ID: uuid.New(), OrganizationID: uuid.New(), ProjectID: projectID}))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), want) {
			t.Errorf("response %s does not hold %s", body, want)
		}
	}
}
