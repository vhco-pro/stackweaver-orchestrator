// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

// GitConnectionUpdateRequest carries only the connection's mutable credential settings.
type GitConnectionUpdateRequest struct {
	Data *struct {
		ID         string                        `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string                        `json:"type"`
		Attributes GitConnectionUpdateAttributes `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *GitConnectionUpdateRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type GitConnectionUpdateAttributes struct {
	Username       jsonapi.NotNull[string]  `json:"username"`
	Token          jsonapi.NotNull[string]  `json:"token"`
	PrivateKey     jsonapi.NotNull[string]  `json:"private-key"`
	Passphrase     jsonapi.NotNull[string]  `json:"passphrase"`
	KnownHosts     jsonapi.NotNull[string]  `json:"known-hosts"`
	CACertificate  jsonapi.Nullable[string] `json:"ca-certificate"`
	GenerateKey    jsonapi.NotNull[bool]    `json:"generate-key"`
	PendingKey     jsonapi.Nullable[string] `json:"pending-key"`
	TestRepository string                   `json:"test-repository"`

	URL                jsonapi.Nullable[string]   `json:"url" doc:"The URL is immutable."`
	AuthMethod         jsonapi.Nullable[string]   `json:"auth-method" doc:"The authentication method is immutable."`
	Provider           jsonapi.Nullable[string]   `json:"provider" doc:"The provider is immutable."`
	OrganizationScoped jsonapi.Nullable[bool]     `json:"organization_scoped" doc:"Use organization-scoped in a scope edit."`
	AllowedProjects    jsonapi.Nullable[[]string] `json:"allowed_projects" doc:"Use the allowed-projects relationship in a scope edit."`
}

// UpdateGenericGit either probes and replaces active settings or edits the pending key.
func (h *VCSConnectionHandlerV2) UpdateGenericGit(c *gin.Context) {
	conn, remote, ok := h.requireManagedGit(c)
	if !ok {
		return
	}
	var body GitConnectionUpdateRequest
	if !bindGitSecretDocument(c, &body) {
		return
	}
	if !jsonapi.ValidatePatchUUID(c, body.Data.ID, conn.ID) {
		return
	}
	req := body.Data.Attributes
	if req.URL.Present || req.AuthMethod.Present || req.Provider.Present {
		gitValidationError(c, "The URL, authentication method and provider cannot change.")
		return
	}
	if req.OrganizationScoped.Present || req.AllowedProjects.Present {
		gitValidationError(c, "Send organization-scoped and allowed-projects in a scope edit.")
		return
	}
	if req.Username.Null || req.Token.Null || req.PrivateKey.Null || req.Passphrase.Null || req.KnownHosts.Null || req.GenerateKey.Null {
		gitValidationError(c, "Only the certificate authority and pending key can be cleared.")
		return
	}
	changes := req.activeChanges()
	if req.GenerateKey.Value || req.PendingKey.Present {
		if len(changes) != 0 || req.Passphrase.Present || req.TestRepository != "" ||
			(req.PendingKey.Present && (!req.PendingKey.Null || req.GenerateKey.Value)) ||
			remote.AuthMethod != models.GitAuthSSHKey {
			gitValidationError(c, "Stage or clear the pending SSH key separately from active settings.")
			return
		}
		var pending gitremote.Key
		if req.GenerateKey.Value {
			var err error
			pending, err = gitremote.GenerateKey()
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not generate an SSH key.")
				return
			}
		}
		remote.PendingPublicKey = pending.Public
		h.replaceGitSettings(c, conn, remote, nil, &pending.Private, map[string]any{"pending-key": true})
		return
	}
	if len(changes) == 0 {
		if req.Passphrase.Present {
			gitValidationError(c, "Provide the private key for this passphrase.")
			return
		}
		jsonapi.WriteDocument(c, http.StatusOK, gitConnectionResource(conn, remote, vcsConnectionAudience{manages: true}))
		return
	}
	if err := gitremote.CheckRepository(req.TestRepository); err != nil {
		gitValidationError(c, err.Error())
		return
	}
	newSecret, err := req.apply(remote)
	if err != nil {
		gitValidationError(c, gitValidationDetail(err))
		return
	}
	done := h.git.admit(c, conn.OrganizationID, false)
	if done == nil {
		return
	}
	defer done()
	var secret string
	if newSecret == nil {
		secret, err = h.git.repo.Secret(remote, false)
	} else {
		secret = *newSecret
	}
	if err != nil {
		writeGitProbeError(c, http.StatusUnprocessableEntity, err)
		return
	}
	if _, err := h.git.provider.Probe(c.Request.Context(), remote, secret, req.TestRepository, "refs/heads/"); err != nil {
		writeGitProbeError(c, http.StatusUnprocessableEntity, err)
		return
	}
	now := time.Now()
	remote.VerifiedAt = &now
	h.replaceGitSettings(c, conn, remote, newSecret, nil, changes)
}

func (r GitConnectionUpdateAttributes) activeChanges() map[string]any {
	changes := make(map[string]any, 4)
	if r.Token.Present || r.PrivateKey.Present {
		changes["credential"] = true
	}
	if r.Username.Present {
		changes["username"] = true
	}
	if r.KnownHosts.Present {
		changes["known-hosts"] = true
	}
	if r.CACertificate.Present {
		changes["ca-certificate"] = true
	}
	return changes
}

func (r GitConnectionUpdateAttributes) apply(remote *models.VCSConnectionGitRemote) (*string, error) {
	address, err := gitremote.ParseAddress(remote.URL)
	if err != nil {
		return nil, errors.New("the stored Git address is invalid")
	}
	if r.Username.Present || r.Token.Present {
		if remote.AuthMethod != models.GitAuthToken || !validGitUsername(r.Username.Value) ||
			(r.Token.Present && (r.Token.Value == "" || strings.ContainsFunc(r.Token.Value, unicode.IsControl))) {
			return nil, errors.New("enter valid token authentication settings for this connection")
		}
		if r.Username.Present {
			remote.Username = r.Username.Value
			if remote.Username == "" {
				remote.Username = "git"
			}
		}
	}
	if r.KnownHosts.Present {
		if address.Transport != gitremote.SSH {
			return nil, errors.New("only SSH connections take host keys")
		}
		remote.KnownHosts, err = gitKnownHosts(address, r.KnownHosts.Value, false)
		if err != nil {
			return nil, err
		}
	}
	if r.CACertificate.Present {
		if address.Transport != gitremote.HTTPS {
			return nil, errors.New("only HTTPS connections take a certificate authority")
		}
		remote.CACertificate, err = gitCertificateBundle(r.CACertificate.Value)
		if err != nil {
			return nil, err
		}
	}
	if r.Passphrase.Present && !r.PrivateKey.Present {
		return nil, errors.New("provide the private key for this passphrase")
	}
	if r.PrivateKey.Present {
		if remote.AuthMethod != models.GitAuthSSHKey {
			return nil, errors.New("only SSH connections take a private key")
		}
		key, err := gitremote.ParseKey(r.PrivateKey.Value, r.Passphrase.Value)
		if err != nil {
			return nil, err
		}
		remote.PublicKey = key.Public
		return &key.Private, nil
	}
	return r.Token.Pointer(), nil
}

func (h *VCSConnectionHandlerV2) replaceGitSettings(c *gin.Context, conn *models.VCSConnection, remote *models.VCSConnectionGitRemote, secret, pending *string, changes map[string]any) {
	if err := h.git.repo.Replace(c.Request.Context(), remote, secret, pending); err != nil {
		writeGitReplacementError(c, err)
		return
	}
	h.git.record(c, "update", conn, changes)
	jsonapi.WriteDocument(c, http.StatusOK, gitConnectionResource(conn, remote, vcsConnectionAudience{manages: true}))
}

func writeGitReplacementError(c *gin.Context, err error) {
	if errors.Is(err, repository.ErrGitCredentialsChanged) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The Git settings changed. Reload the connection and try again.")
		return
	}
	jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not save the Git connection settings.")
}

// ActivateGitKey tests a staged key before it replaces the stored active key.
func (h *VCSConnectionHandlerV2) ActivateGitKey(c *gin.Context) {
	conn, remote, ok := h.requireManagedGit(c)
	if !ok {
		return
	}
	var body GitConnectionActionRequest
	if !jsonapi.BindDocument(c, &body, gitTestsType) {
		return
	}
	repo := body.Data.Attributes.Repository
	if err := gitremote.CheckRepository(repo); err != nil {
		gitValidationError(c, err.Error())
		return
	}
	if remote.AuthMethod != models.GitAuthSSHKey || remote.PendingPublicKey == "" {
		gitValidationError(c, "Stage a new SSH key before activating it.")
		return
	}
	done := h.git.admit(c, conn.OrganizationID, false)
	if done == nil {
		return
	}
	defer done()
	secret, err := h.git.repo.Secret(remote, true)
	if err != nil {
		writeGitTest(c, conn, nil, err)
		return
	}
	ctx := c.Request.Context()
	refs, err := h.git.provider.Probe(ctx, remote, secret, repo, "refs/heads/")
	if err != nil {
		writeGitTest(c, conn, nil, err)
		return
	}
	now := time.Now()
	remote.PublicKey, remote.PendingPublicKey, remote.VerifiedAt = remote.PendingPublicKey, "", &now
	empty := ""
	if err := h.git.repo.Replace(ctx, remote, &secret, &empty); err != nil {
		writeGitReplacementError(c, err)
		return
	}
	h.git.record(c, "update", conn, map[string]any{"credential": true, "pending-key": true})
	writeGitTest(c, conn, refs, nil)
}
