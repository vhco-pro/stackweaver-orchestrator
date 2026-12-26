// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The job API shows a sensitive variable's key with the placeholder, never its sealed value.
func TestFormatJobResponse_ShowsSensitiveVariablesAsThePlaceholder(t *testing.T) {
	job := &models.AnsibleJob{
		ID:              uuid.New(),
		ExtraVars:       models.JobExtraVars{"region": "eu-west"},
		SecretExtraVars: models.JobSecretVars{"db_password": "sealed-ciphertext"},
	}
	res := formatJobResponse(job, variableSetReads{organization: true, project: true}, "")
	if got := res.Attributes.ExtraVars["db_password"]; got != models.EncryptedPlaceholder {
		t.Errorf("db_password = %v, want %q", got, models.EncryptedPlaceholder)
	}
	if got := res.Attributes.ExtraVars["region"]; got != "eu-west" {
		t.Errorf("region = %v, want eu-west", got)
	}
	if _, ok := job.ExtraVars["db_password"]; ok {
		t.Error("formatting the response changed the job's stored extra vars")
	}
	body, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sealed-ciphertext") {
		t.Errorf("the response holds the sealed value: %s", body)
	}
	// Nothing that serialises the job itself carries the sealed values.
	raw, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sealed-ciphertext") {
		t.Errorf("the job's JSON holds the sealed value: %s", raw)
	}
}
