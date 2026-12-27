// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A credential and its type belong to one organization (#991, D3): the database holds them to it, and a pair
// that does not match, stored past the database's check, gives nobody a look at the other type.

//go:build integration

package ansible_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// foreignType stores a type of the fixture's second organization. Its name, field and variable are unique.
func (f *typesFixture) foreignType(t *testing.T) *models.AnsibleCredentialType {
	t.Helper()
	credentialType := &models.AnsibleCredentialType{
		OrganizationID: f.neighbour.ID, Name: "Neighbour type",
		Inputs:    []byte(`{"fields":[{"id":"value","label":"Value"},{"id":"neighbour_field","label":"Neighbour field"}]}`),
		Injectors: []byte(`{"env":{"NEIGHBOUR_VARIABLE":"{{ value }}"}}`),
	}
	f.create(t, credentialType)
	return credentialType
}

func TestCredentialTypeOrganization_StorageRefusesAnother(t *testing.T) {
	f := newSetFixture(t)
	foreign := f.foreignType(t)
	own := f.credential(t, "own", object{})
	created := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.org.ID, Name: "created", Type: models.CredentialTypeCustom, CredentialTypeID: &foreign.ID}
	t.Cleanup(func() {
		f.db.Where("id IN ?", []any{own, created.ID}).Delete(&models.AnsibleCredential{})
	})
	var ownType models.AnsibleCredentialType
	if err := f.db.Where("organization_id = ? AND name = ?", f.org.ID, "own type").First(&ownType).Error; err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"a new credential of a foreign type": f.db.Omit("Organization", "Project", "CustomType").Create(created).Error,
		"a credential given a foreign type":  f.db.Model(&models.AnsibleCredential{}).Where("id = ?", own).Update("credential_type_id", foreign.ID).Error,
		"a type in use of another owner":     f.db.Model(&models.AnsibleCredentialType{}).Where("id = ?", ownType.ID).Update("organization_id", f.neighbour.ID).Error,
		"a credential moved from its type":   f.db.Model(&models.AnsibleCredential{}).Where("id = ?", own).Update("organization_id", f.neighbour.ID).Error,
	} {
		if err == nil || !strings.Contains(err.Error(), "fk_ansible_credentials_custom_type") {
			t.Errorf("%s: %v, want it refused by the foreign key", name, err)
		}
	}
}

func TestCredentialTypeOrganization_AStoredPairShowsNothing(t *testing.T) {
	f := newSetFixture(t)
	foreign := f.foreignType(t)
	first, second := f.credential(t, "first", object{}), f.credential(t, "second", object{})
	mismatched := []string{first, second}
	// Past the foreign key, which only a superuser can do.
	point := func(typeID *uuid.UUID) error {
		return f.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec("SET LOCAL session_replication_role = replica").Error; err != nil {
				return err
			}
			return tx.Model(&models.AnsibleCredential{}).Where("id IN ?", mismatched).Update("credential_type_id", typeID).Error
		})
	}
	template := f.template(t)
	if err := point(&foreign.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := point(nil); err != nil {
			t.Error(err)
		}
	})

	path := func(id string) string { return "/api/v2/ansible/credentials/" + id }
	launch := "/api/v2/organizations/" + f.org.Name + "/ansible/jobs"
	attached := object{"data": object{"type": "ansible-credentials", "id": first}}
	for name, tt := range map[string]struct {
		method, path string
		document     any
		statuses     []int
	}{
		"read":                  {http.MethodGet, path(first), nil, []int{http.StatusOK}},
		"list":                  {http.MethodGet, f.credentialsPath(), nil, []int{http.StatusOK}},
		"list by kind":          {http.MethodGet, f.credentialsPath() + "?filter[type]=custom", nil, []int{http.StatusOK}},
		"change the inputs":     {http.MethodPatch, path(first), change(object{"value": "y"}), []int{http.StatusNotFound}},
		"change unknown inputs": {http.MethodPatch, path(first), change(object{"other": "y"}), []int{http.StatusNotFound}},
		"rename": {
			http.MethodPatch, path(first), object{"data": object{"type": "ansible-credentials", "attributes": object{"name": "renamed"}}}, []int{http.StatusNotFound},
		},
		"attach":        {http.MethodPost, template + "/credentials", attached, []int{http.StatusConflict}},
		"launch":        {http.MethodPost, launch, f.document("ansible-jobs", first), []int{http.StatusBadRequest}},
		"launch of two": {http.MethodPost, launch, f.document("ansible-jobs", first, second), []int{http.StatusBadRequest}},
	} {
		status, body := f.send(t, f.manager, tt.method, tt.path, tt.document)
		if !slices.Contains(tt.statuses, status) {
			t.Errorf("%s: %d %s, want one of %v", name, status, body, tt.statuses)
		}
		for _, shown := range []string{foreign.ID.String(), "Neighbour", "neighbour_field", "NEIGHBOUR_VARIABLE", f.neighbour.Name} {
			if strings.Contains(body, shown) {
				t.Errorf("%s shows %s of the other organization's type: %s", name, shown, body)
			}
		}
	}
	// It can still be removed.
	f.want(t, http.StatusNoContent, f.manager, http.MethodDelete, path(second), nil)
}
