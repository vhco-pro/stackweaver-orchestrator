// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The cache timeout of a fresh playbook (#549) as the API takes and answers it.

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestPlaybookCacheTimeout(t *testing.T) {
	f := setupRequestContract(t)
	collection := "/organizations/" + f.orgName + "/ansible/playbooks"
	document := func(attrs string) string {
		return `{"data":{"type":"ansible-playbooks","attributes":{` + attrs + `}}}`
	}

	created := one(t, f.accepted(t, http.MethodPost, collection,
		document(`"name":"timeout-`+f.orgName+`","source-mode":"fresh","update-cache-timeout":300`), http.StatusCreated), "ansible-playbooks")
	if got := created.Attributes["update-cache-timeout"]; got != float64(300) {
		t.Errorf("created update-cache-timeout = %#v, want 300", got)
	}
	unset := one(t, f.accepted(t, http.MethodPost, collection, document(`"name":"default-`+f.orgName+`"`), http.StatusCreated), "ansible-playbooks")
	if got := unset.Attributes["update-cache-timeout"]; got != float64(0) {
		t.Errorf("update-cache-timeout without a value = %#v, want 0", got)
	}

	single := "/ansible/playbooks/" + created.ID
	for _, tc := range []struct {
		name, attrs string
		want        int
	}{
		{"an edit sets it", `"update-cache-timeout":600`, 600},
		{"an edit that does not name it keeps it", `"description":"edited"`, 600},
		{"null keeps it", `"update-cache-timeout":null`, 600},
		{"the longest", `"update-cache-timeout":2147483647`, 2147483647},
		{"0 turns it off", `"update-cache-timeout":0`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := one(t, f.accepted(t, http.MethodPatch, single, document(tc.attrs), http.StatusOK), "ansible-playbooks")
			if got.Attributes["update-cache-timeout"] != float64(tc.want) {
				t.Errorf("update-cache-timeout = %#v, want %d", got.Attributes["update-cache-timeout"], tc.want)
			}
			var stored models.AnsiblePlaybook
			if err := f.db.Take(&stored, "id = ?", created.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.UpdateCacheTimeout != tc.want {
				t.Errorf("stored %d, want %d", stored.UpdateCacheTimeout, tc.want)
			}
		})
	}

	for name, value := range map[string]string{"negative": "-1", "too long": "2147483648", "no 64-bit number": "9223372036854775808"} {
		t.Run(name+" is refused", func(t *testing.T) {
			for _, request := range [][3]string{
				{http.MethodPost, collection, `"name":"refused-` + f.orgName + `",`},
				{http.MethodPatch, single, ""},
			} {
				status, _, raw := f.call(t, request[0], request[1], document(request[2]+`"update-cache-timeout":`+value))
				if status != http.StatusUnprocessableEntity ||
					!strings.Contains(string(raw), "update-cache-timeout must be between 0 and 2147483647 seconds") ||
					!strings.Contains(string(raw), "/data/attributes/update-cache-timeout") {
					t.Errorf("%s = %d %s, want 422 that names the attribute and its range", request[0], status, raw)
				}
			}
		})
	}
}
