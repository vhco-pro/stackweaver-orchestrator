// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/stretchr/testify/require"
)

func TestHostVariablesDisplay(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	const literal = `<b>{{ cloud_tag }}</b>`
	const stored = `{
		"tag": {"__ansible_unsafe": "<b>{{ cloud_tag }}</b>"},
		"vault": {"__ansible_vault": "ciphertext"},
		"nested": [{"tag": {"__ansible_unsafe": "{{ raw }}"}, "vault": {"__ansible_vault": "ciphertext"}},
			9007199254740993, 0.1234567890123456789, true, null],
		"plain": {"__ansible_unsafe": "a regular key", "other": 2},
		"id": 9007199254740993
	}`
	require.NoError(t, f.db.Model(&models.AnsibleInventoryHost{}).Where("id = ?", f.hostID).
		UpdateColumn("variables", json.RawMessage(stored)).Error)

	orgs := repository.NewOrganizationRepository(f.db)
	h := NewHostHandler(ansiblesvc.NewInventoryService(f.inventoryRepo, orgs), f.inventoryRepo,
		auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	router := storedAsSentRouter()
	router.GET("/ansible/inventories/:id/hosts", h.List)
	router.GET("/ansible/hosts/:id", h.Get)
	router.PATCH("/ansible/hosts/:id", h.Update)
	detail := "/ansible/hosts/" + f.hostID
	list := "/ansible/inventories/" + f.inventoryID + "/hosts"

	type resource struct {
		Attributes map[string]json.RawMessage `json:"attributes"`
	}
	var expectedVariables map[string]any
	decoder := json.NewDecoder(strings.NewReader(stored))
	decoder.UseNumber()
	require.NoError(t, decoder.Decode(&expectedVariables))
	check := func(t *testing.T, item resource) {
		t.Helper()
		var display map[string]string
		require.Contains(t, item.Attributes, "variables-display")
		require.NoError(t, json.Unmarshal(item.Attributes["variables-display"], &display))
		require.Equal(t, map[string]string{
			"tag": literal, "vault": "Vault-encrypted", "id": "9007199254740993",
			"nested": `[{"tag":"{{ raw }}","vault":"Vault-encrypted"},9007199254740993,0.1234567890123456789,true,null]`,
			"plain":  `{"__ansible_unsafe":"a regular key","other":2}`,
		}, display)
		var original map[string]any
		decoder := json.NewDecoder(bytes.NewReader(item.Attributes["variables"]))
		decoder.UseNumber()
		require.NoError(t, decoder.Decode(&original))
		require.Equal(t, expectedVariables, original)
	}
	get := func(t *testing.T) resource {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodGet, detail, f.owner.ID, "")
		require.Equal(t, http.StatusOK, code, string(body))
		var doc struct{ Data resource }
		require.NoError(t, json.Unmarshal(body, &doc))
		return doc.Data
	}

	t.Run("detail", func(t *testing.T) { check(t, get(t)) })
	t.Run("list", func(t *testing.T) {
		code, body := storedAsSentCall(t, router, http.MethodGet, list, f.owner.ID, "")
		require.Equal(t, http.StatusOK, code, string(body))
		var doc struct{ Data []resource }
		require.NoError(t, json.Unmarshal(body, &doc))
		require.Len(t, doc.Data, 1)
		check(t, doc.Data[0])
	})
	t.Run("PATCH ignores display and accepts the original variables", func(t *testing.T) {
		original := get(t).Attributes["variables"]
		for _, attrs := range []map[string]any{
			{"variables-display": map[string]string{"tag": "forged"}},
			{"variables-display": map[string]string{"tag": "forged"}, "variables": original},
		} {
			code, body := storedAsSentCall(t, router, http.MethodPatch, detail, f.owner.ID, hostDoc(t, attrs))
			require.Equal(t, http.StatusOK, code, string(body))
			var doc struct{ Data resource }
			require.NoError(t, json.Unmarshal(body, &doc))
			check(t, doc.Data)
		}
		check(t, get(t))
	})
	t.Run("a caller without inventory read gets neither field", func(t *testing.T) {
		for _, path := range []string{detail, list} {
			for user, want := range map[uuid.UUID]int{f.outsider.ID: http.StatusNotFound, uuid.Nil: http.StatusUnauthorized} {
				code, body := storedAsSentCall(t, router, http.MethodGet, path, user, "")
				require.Equal(t, want, code, string(body))
				require.NotContains(t, string(body), `"variables"`)
				require.NotContains(t, string(body), `"variables-display"`)
				require.NotContains(t, string(body), "ciphertext")
			}
		}
	})
}
