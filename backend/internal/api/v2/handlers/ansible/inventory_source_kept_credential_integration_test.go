// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Changing what an inventory source's credential is used with takes credential read, like naming
// the credential does. Someone with inventory write alone may still edit the rest of the source, and
// may change the configuration when the same edit detaches the credential.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialUse_SourceEdit

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestCredentialUse_SourceEditKeepingItsCredential(t *testing.T) {
	f := setupCredentialUse(t)
	awsCred := uuid.MustParse(f.awsCred)
	source := &models.AnsibleInventorySource{
		ID: uuid.New(), InventoryID: f.ownInventory, Name: "creduse-kept", Type: models.InventorySourceTypeAWS,
		CredentialID: &awsCred, Config: models.InventorySourceConfig{"regions": []any{"eu-west-1"}},
	}
	if err := f.db.Create(source).Error; err != nil {
		t.Fatal(err)
	}
	patch := func(attrs map[string]any) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/inventory-sources/"+source.ID.String(),
			neighbourDocument(t, "ansible-inventory-sources", attrs, nil, nil))
	}
	stored := func(t *testing.T) models.AnsibleInventorySource {
		t.Helper()
		var s models.AnsibleInventorySource
		if err := f.db.First(&s, "id = ?", source.ID).Error; err != nil {
			t.Fatal(err)
		}
		return s
	}
	regions := func(s models.AnsibleInventorySource) string {
		list, _ := s.Config["regions"].([]any)
		if len(list) != 1 {
			return ""
		}
		region, _ := list[0].(string)
		return region
	}
	elsewhere := map[string]any{"regions": []string{"us-east-1"}}

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleInventories: true}, nil)
	code, body := patch(map[string]any{"config": elsewhere})
	assertStatus(t, "another configuration without credential read", code, body, http.StatusForbidden)
	if s := stored(t); regions(s) != "eu-west-1" || s.CredentialID == nil {
		t.Errorf("the refused edit left regions %v, credential %v", s.Config["regions"], s.CredentialID)
	}
	code, body = patch(map[string]any{"description": "edited", "config": map[string]any{"regions": []string{"eu-west-1"}}})
	assertStatus(t, "the same configuration and a description", code, body, http.StatusOK)
	code, body = patch(map[string]any{"hostname-var": "private_ip", "overwrite": true})
	assertStatus(t, "options that are no part of what the credential is used with", code, body, http.StatusOK)
	if s := stored(t); s.Description != "edited" || s.HostnameVar != "private_ip" || !s.Overwrite || regions(s) != "eu-west-1" || s.CredentialID == nil {
		t.Errorf("the allowed edits left description %q, hostname variable %q, overwrite %t, regions %v, credential %v",
			s.Description, s.HostnameVar, s.Overwrite, s.Config["regions"], s.CredentialID)
	}

	// The run image is the program that receives the credential.
	image := &models.RunImage{ID: uuid.New(), OrganizationID: f.org, Name: "creduse-" + uuid.NewString()[:8], Kind: models.RunImageKindAnsible, Image: "registry.example.test/ee:1"}
	if err := f.db.Create(image).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventorySource{}).Where("id = ?", source.ID).Update("run_image_id", nil)
		f.db.Where("id = ?", image.ID).Delete(&models.RunImage{})
	})
	code, body = patch(map[string]any{"run-image-id": image.ID.String()})
	assertStatus(t, "a run image without credential read", code, body, http.StatusForbidden)
	if s := stored(t); s.RunImageID != nil {
		t.Errorf("the refused edit left run image %v", s.RunImageID)
	}
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
	code, body = patch(map[string]any{"run-image-id": image.ID.String()})
	assertStatus(t, "a run image with credential read", code, body, http.StatusOK)
	if s := stored(t); s.RunImageID == nil || *s.RunImageID != image.ID {
		t.Errorf("with credential read: run image %v, want %s", s.RunImageID, image.ID)
	}
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleInventories: true}, nil)

	// Decided on the row as the edit finds it under its lock: a credential attached meanwhile counts,
	// and one detached meanwhile no longer does.
	if err := f.db.Model(source).Update("credential_id", nil).Error; err != nil {
		t.Fatal(err)
	}
	holder := holdRow(t, f.db, "ansible_inventory_sources", source.ID, "credential_id = ?", awsCred)
	done := inBackground(func() { code, body = patch(map[string]any{"config": elsewhere}) })
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "another configuration for a source that got a credential meanwhile", code, body, http.StatusForbidden)

	holder = holdRow(t, f.db, "ansible_inventory_sources", source.ID, "credential_id = NULL")
	done = inBackground(func() { code, body = patch(map[string]any{"config": elsewhere}) })
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "another configuration for a source that lost its credential meanwhile", code, body, http.StatusOK)
	if s := stored(t); regions(s) != "us-east-1" {
		t.Errorf("regions = %v, want the edit written", s.Config["regions"])
	}

	if err := f.db.Model(source).Updates(map[string]any{"credential_id": awsCred, "config": models.InventorySourceConfig{"regions": []any{"eu-west-1"}}}).Error; err != nil {
		t.Fatal(err)
	}
	code, body = patch(map[string]any{"config": elsewhere, "credential-id": ""})
	assertStatus(t, "another configuration in an edit that detaches the credential", code, body, http.StatusOK)
	if s := stored(t); regions(s) != "us-east-1" || s.CredentialID != nil {
		t.Errorf("after detaching: regions %v, credential %v", s.Config["regions"], s.CredentialID)
	}

	if err := f.db.Model(source).Updates(map[string]any{"credential_id": awsCred}).Error; err != nil {
		t.Fatal(err)
	}
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
	code, body = patch(map[string]any{"config": map[string]any{"regions": []string{"eu-central-1"}}})
	assertStatus(t, "another configuration with credential read", code, body, http.StatusOK)
	if s := stored(t); regions(s) != "eu-central-1" || s.CredentialID == nil {
		t.Errorf("with credential read: regions %v, credential %v", s.Config["regions"], s.CredentialID)
	}
}
