// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestJobShowsItsCallbackAddress: the job resource names the address that called (#1647, AC-01), and
// is empty rather than absent for a job no callback started.
func TestJobShowsItsCallbackAddress(t *testing.T) {
	for _, address := range []string{"192.0.2.7", ""} {
		raw, err := json.Marshal(formatJobResponse(&models.AnsibleJob{ID: uuid.New(), CallbackAddress: address}, variableSetReads{}, ""))
		if err != nil {
			t.Fatal(err)
		}
		if want := `"callback-address":"` + address + `"`; !strings.Contains(string(raw), want) {
			t.Errorf("the job resource lacks %s: %s", want, raw)
		}
	}
}
