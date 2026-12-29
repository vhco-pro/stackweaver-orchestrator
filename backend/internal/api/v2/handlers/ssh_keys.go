// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

// SSHKeyTypeTFE is the JSON:API type of TFE's ssh-keys routes.
const SSHKeyTypeTFE = "ssh-keys"

// SSHKeyAttributes is TFE's ssh-key: the name alone. The key text is write-only.
type SSHKeyAttributes struct {
	Name string `json:"name"`
}

// SSHKeyRequest is TFE's create and update document: name, and value on create.
type SSHKeyRequest struct {
	Data *sshKeyData `json:"data" binding:"required"`
}

type sshKeyData struct {
	Type       string `json:"type"`
	Attributes struct {
		Name  *string `json:"name"`
		Value *string `json:"value"`
	} `json:"attributes"`
}

type updateSSHKeyRequest struct {
	Data *struct {
		sshKeyData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *SSHKeyRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func (r *updateSSHKeyRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func sshKeyResource(c *models.GitCredential) jsonapi.Resource[SSHKeyAttributes] {
	return jsonapi.Resource[SSHKeyAttributes]{
		ID: c.ID, Type: SSHKeyTypeTFE, Attributes: SSHKeyAttributes{Name: c.Name},
		Links: jsonapi.SelfLink{Self: "/api/v2/ssh-keys/" + c.ID},
	}
}

// ListSSHKeys handles GET /api/v2/organizations/:name/ssh-keys: the organization's ssh-key credentials.
func (h *GitCredentialHandler) ListSSHKeys(c *gin.Context) {
	s, ok := h.orgScope(c, false)
	if !ok {
		return
	}
	list, err := h.repo.ListByOrganization(c.Request.Context(), s.org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to list SSH keys")
		return
	}
	data := make([]jsonapi.Resource[SSHKeyAttributes], 0, len(list))
	for i := range list {
		if list[i].Kind == models.GitCredentialKindSSHKey {
			data = append(data, sshKeyResource(&list[i]))
		}
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// CreateSSHKey handles POST /api/v2/organizations/:name/ssh-keys. The key serves any host whose host
// key is pinned until a host is set through the native route.
func (h *GitCredentialHandler) CreateSSHKey(c *gin.Context) {
	s, ok := h.orgScope(c, true)
	if !ok {
		return
	}
	var req SSHKeyRequest
	if !jsonapi.BindDocument(c, &req, SSHKeyTypeTFE) {
		return
	}
	a := req.Data.Attributes
	if a.Name == nil || a.Value == nil {
		unprocessable(c, "data.attributes", "name and value are required")
		return
	}
	cred := &models.GitCredential{OrganizationID: s.org.ID, Kind: models.GitCredentialKindSSHKey, Name: *a.Name}
	if err := cred.Validate(); err != nil {
		unprocessable(c, "data.attributes", err.Error())
		return
	}
	if err := validPrivateKey(*a.Value); err != nil {
		unprocessable(c, "data.attributes.value", err.Error())
		return
	}
	enc, err := h.cipher.Encrypt(*a.Value)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to store the SSH key")
		return
	}
	cred.EncryptedSecret = enc
	if err := h.repo.CreateWithGrants(c.Request.Context(), cred, nil, nil); err != nil {
		h.writeWriteError(c, err)
		return
	}
	h.record(c, "create", s.org, cred, nil)
	jsonapi.WriteDocument(c, http.StatusCreated, sshKeyResource(cred))
}

// GetSSHKey handles GET /api/v2/ssh-keys/:id.
func (h *GitCredentialHandler) GetSSHKey(c *gin.Context) {
	if _, cred, ok := h.credentialScope(c, false, models.GitCredentialKindSSHKey); ok {
		jsonapi.WriteDocument(c, http.StatusOK, sshKeyResource(cred))
	}
}

// UpdateSSHKey handles PATCH /api/v2/ssh-keys/:id; TFE changes only the name.
func (h *GitCredentialHandler) UpdateSSHKey(c *gin.Context) {
	s, cred, ok := h.credentialScope(c, true, models.GitCredentialKindSSHKey)
	if !ok {
		return
	}
	var req updateSSHKeyRequest
	if !jsonapi.BindDocument(c, &req, SSHKeyTypeTFE) {
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, cred.ID, "resource") {
		return
	}
	loaded := *cred
	if req.Data.Attributes.Name != nil {
		cred.Name = *req.Data.Attributes.Name
	}
	if err := cred.Validate(); err != nil {
		unprocessable(c, "data.attributes", err.Error())
		return
	}
	if err := h.repo.Update(c.Request.Context(), &loaded, cred, nil); err != nil {
		h.writeWriteError(c, err)
		return
	}
	h.record(c, "update", s.org, cred, nil)
	jsonapi.WriteDocument(c, http.StatusOK, sshKeyResource(cred))
}

// DeleteSSHKey handles DELETE /api/v2/ssh-keys/:id; workspaces it was assigned to lose it.
func (h *GitCredentialHandler) DeleteSSHKey(c *gin.Context) {
	s, cred, ok := h.credentialScope(c, true, models.GitCredentialKindSSHKey)
	if !ok {
		return
	}
	if err := h.repo.Delete(c.Request.Context(), s.org.ID, cred.ID); err != nil {
		h.writeWriteError(c, err)
		return
	}
	h.record(c, "delete", s.org, cred, nil)
	c.Status(http.StatusNoContent)
}
