// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"golang.org/x/crypto/ssh"
)

// GitCredentialTypeNative is the JSON:API type of the native git credential routes.
const GitCredentialTypeNative = "git-credentials"

// SecretCipher encrypts and decrypts a credential's secret at rest; the variable service is one.
type SecretCipher interface {
	Encrypt(string) (string, error)
	Decrypt(string) (string, error)
}

// GitCredentialHandler serves an organization's Git credentials: the native git-credentials routes
// and, over the ssh-key kind, TFE's ssh-keys routes and the workspace ssh-key relationship.
type GitCredentialHandler struct {
	repo        *repository.GitCredentialRepository
	orgRepo     *repository.OrganizationRepository
	vcsRepo     *repository.VCSConnectionRepository
	authService *auth.Service
	rbacService *rbac.Service
	cipher      SecretCipher
	recorder    coreaudit.Recorder
}

// NewGitCredentialHandler returns the handler. recorder may be nil.
func NewGitCredentialHandler(repo *repository.GitCredentialRepository, orgRepo *repository.OrganizationRepository,
	vcsRepo *repository.VCSConnectionRepository, authService *auth.Service, rbacService *rbac.Service,
	cipher SecretCipher, recorder coreaudit.Recorder,
) *GitCredentialHandler {
	return &GitCredentialHandler{
		repo: repo, orgRepo: orgRepo, vcsRepo: vcsRepo, authService: authService,
		rbacService: rbacService, cipher: cipher, recorder: recorder,
	}
}

// GitCredentialAttributes is what a read returns. No token or private key is ever in it.
type GitCredentialAttributes struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Host       string `json:"host"`
	PathPrefix string `json:"path-prefix"`
	Username   string `json:"username"`
	KnownHosts string `json:"known-hosts"`
	Global     bool   `json:"global"`
	SecretSet  bool   `json:"secret-set"`
	CreatedAt  string `json:"created-at"`
	UpdatedAt  string `json:"updated-at"`
}

// GitCredentialRelationships links a credential to its organization, connection and grants.
type GitCredentialRelationships struct {
	Organization  jsonapi.Relationship     `json:"organization"`
	VCSConnection jsonapi.Relationship     `json:"vcs-connection"`
	Workspaces    jsonapi.ManyRelationship `json:"workspaces"`
	Projects      jsonapi.ManyRelationship `json:"projects"`
}

// GitCredentialRequest is the create and update document of the native routes.
type GitCredentialRequest struct {
	Data *gitCredentialData `json:"data" binding:"required"`
}

type gitCredentialData struct {
	Type       string `json:"type"`
	Attributes struct {
		Name       *string `json:"name"`
		Kind       *string `json:"kind"`
		Host       *string `json:"host"`
		PathPrefix *string `json:"path-prefix"`
		Username   *string `json:"username"`
		Token      *string `json:"token"`
		PrivateKey *string `json:"private-key"`
		KnownHosts *string `json:"known-hosts"`
		Global     *bool   `json:"global"`
	} `json:"attributes"`
	Relationships struct {
		VCSConnection *jsonapi.Relationship     `json:"vcs-connection"`
		Workspaces    *jsonapi.ManyRelationship `json:"workspaces"`
		Projects      *jsonapi.ManyRelationship `json:"projects"`
	} `json:"relationships"`
}

type updateGitCredentialRequest struct {
	Data *struct {
		gitCredentialData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *GitCredentialRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func (r *updateGitCredentialRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// GitCredentialGrantRequest is the body of the workspaces and projects relationship routes.
type GitCredentialGrantRequest struct {
	Data []jsonapi.ResourceID `json:"data" binding:"required"`
}

// gitCredentialScope is a caller's resolved organization and access.
type gitCredentialScope struct {
	org    *models.Organization
	access rbac.GitCredentialAccess
	userID uuid.UUID
}

// scope resolves the caller's access to the organization. It writes the answer and returns false
// for an unauthenticated caller and for a non-member, who gets missing: what the route answers for a name
// or an ID that names nothing.
func (h *GitCredentialHandler) scope(c *gin.Context, org *models.Organization, missing string) (*gitCredentialScope, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, jsonapi.TitleUnauthorized, "Authentication required")
		return nil, false
	}
	workspaces, err := h.repo.OrganizationWorkspaces(c.Request.Context(), org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to check permissions")
		return nil, false
	}
	access, err := h.rbacService.GitCredentialAccess(c.Request.Context(), user.ID, org.ID, workspaces)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to check permissions")
		return nil, false
	}
	if !access.Member {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, missing)
		return nil, false
	}
	return &gitCredentialScope{org: org, access: access, userID: user.ID}, true
}

func (s *gitCredentialScope) allow(c *gin.Context, write bool) bool {
	if write && !s.access.Write || !write && !s.access.Read {
		jsonapi.WriteError(c, http.StatusForbidden, jsonapi.TitleForbidden,
			"Managing Git credentials and SSH keys needs the organization's manage VCS settings permission")
		return false
	}
	return true
}

// orgScope resolves /organizations/:name routes.
func (h *GitCredentialHandler) orgScope(c *gin.Context, write bool) (*gitCredentialScope, bool) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Organization not found")
		return nil, false
	}
	s, ok := h.scope(c, org, "Organization not found")
	if !ok || !s.allow(c, write) {
		return nil, false
	}
	return s, true
}

// credentialScope resolves /git-credentials/:id and /ssh-keys/:id routes: the credential's own
// organization decides access, and a caller outside it gets 404 as for an unknown ID.
func (h *GitCredentialHandler) credentialScope(c *gin.Context, write bool, kinds ...string) (*gitCredentialScope, *models.GitCredential, bool) {
	cred, err := h.repo.GetByID(c.Request.Context(), c.Param("id"))
	if err != nil || (len(kinds) > 0 && !contains(kinds, cred.Kind)) {
		h.writeLookupError(c, err)
		return nil, nil, false
	}
	org, err := h.orgRepo.GetByID(cred.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Git credential not found")
		return nil, nil, false
	}
	s, ok := h.scope(c, org, "Git credential not found")
	if !ok {
		return nil, nil, false
	}
	if !s.allow(c, write) {
		return nil, nil, false
	}
	return s, cred, true
}

func (h *GitCredentialHandler) writeLookupError(c *gin.Context, err error) {
	if err == nil || errors.Is(err, repository.ErrGitCredentialNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Git credential not found")
		return
	}
	jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the Git credential")
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// List handles GET /api/v2/organizations/:name/git-credentials.
func (h *GitCredentialHandler) List(c *gin.Context) {
	s, ok := h.orgScope(c, false)
	if !ok {
		return
	}
	list, err := h.repo.ListByOrganization(c.Request.Context(), s.org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to list Git credentials")
		return
	}
	data := make([]jsonapi.Resource[GitCredentialAttributes], 0, len(list))
	for i := range list {
		res, err := h.resource(c.Request.Context(), s.org, &list[i])
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to list Git credentials")
			return
		}
		data = append(data, res)
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// Get handles GET /api/v2/git-credentials/:id.
func (h *GitCredentialHandler) Get(c *gin.Context) {
	s, cred, ok := h.credentialScope(c, false)
	if !ok {
		return
	}
	res, err := h.resource(c.Request.Context(), s.org, cred)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the Git credential")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, res)
}

// Create handles POST /api/v2/organizations/:name/git-credentials.
func (h *GitCredentialHandler) Create(c *gin.Context) {
	s, ok := h.orgScope(c, true)
	if !ok {
		return
	}
	var req GitCredentialRequest
	if !jsonapi.BindDocument(c, &req, GitCredentialTypeNative) {
		return
	}
	a := req.Data.Attributes
	cred := &models.GitCredential{OrganizationID: s.org.ID}
	if a.Kind == nil {
		unprocessable(c, "data.attributes.kind", "is required")
		return
	}
	cred.Kind = *a.Kind
	if !h.apply(c, s, cred, req.Data, true) {
		return
	}
	workspaces, projects, ok := grantIDs(c, req.Data.Relationships.Workspaces, req.Data.Relationships.Projects)
	if !ok {
		return
	}
	if err := h.repo.CreateWithGrants(c.Request.Context(), cred, workspaces, projects); err != nil {
		h.writeWriteError(c, err)
		return
	}
	h.record(c, "create", s.org, cred, nil)
	res, err := h.resource(c.Request.Context(), s.org, cred)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the Git credential")
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, res)
}

// Update handles PATCH /api/v2/git-credentials/:id. The kind never changes.
func (h *GitCredentialHandler) Update(c *gin.Context) {
	s, cred, ok := h.credentialScope(c, true)
	if !ok {
		return
	}
	var req updateGitCredentialRequest
	if !jsonapi.BindDocument(c, &req, GitCredentialTypeNative) {
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, cred.ID, "resource") {
		return
	}
	if req.Data.Attributes.Kind != nil && *req.Data.Attributes.Kind != cred.Kind {
		unprocessable(c, "data.attributes.kind", "cannot change; create a new credential instead")
		return
	}
	loaded := *cred
	if !h.apply(c, s, cred, &req.Data.gitCredentialData, false) {
		return
	}
	var decrypt func(string) (string, error)
	if h.cipher != nil {
		decrypt = h.cipher.Decrypt
	}
	workspaces, projects, ok := grantIDs(c, req.Data.Relationships.Workspaces, req.Data.Relationships.Projects)
	if !ok {
		return
	}
	changes, err := h.repo.UpdateWithGrants(c.Request.Context(), &loaded, cred, workspaces, projects, decrypt)
	if err != nil {
		h.writeWriteError(c, err)
		return
	}
	h.recordGrantEdit(c, s.org, cred, changes)
	res, err := h.resource(c.Request.Context(), s.org, cred)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the Git credential")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, res)
}

// Delete handles DELETE /api/v2/git-credentials/:id.
func (h *GitCredentialHandler) Delete(c *gin.Context) {
	s, cred, ok := h.credentialScope(c, true)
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

// GrantWorkspaces handles POST /api/v2/git-credentials/:id/relationships/workspaces.
func (h *GitCredentialHandler) GrantWorkspaces(c *gin.Context) { h.changeGrants(c, "workspaces", true) }

// RevokeWorkspaces handles DELETE /api/v2/git-credentials/:id/relationships/workspaces.
func (h *GitCredentialHandler) RevokeWorkspaces(c *gin.Context) {
	h.changeGrants(c, "workspaces", false)
}

// GrantProjects handles POST /api/v2/git-credentials/:id/relationships/projects.
func (h *GitCredentialHandler) GrantProjects(c *gin.Context) { h.changeGrants(c, "projects", true) }

// RevokeProjects handles DELETE /api/v2/git-credentials/:id/relationships/projects.
func (h *GitCredentialHandler) RevokeProjects(c *gin.Context) { h.changeGrants(c, "projects", false) }

func (h *GitCredentialHandler) changeGrants(c *gin.Context, kind string, grant bool) {
	s, cred, ok := h.credentialScope(c, true)
	if !ok {
		return
	}
	var req GitCredentialGrantRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "The body must be a JSON:API document whose data is a list of "+kind+" identifiers")
		return
	}
	ctx := c.Request.Context()
	var err error
	if kind == "workspaces" {
		ids, ok := identifiers(c, req.Data, "workspaces")
		if !ok {
			return
		}
		if grant {
			err = h.repo.GrantWorkspacesInOrganization(ctx, s.org.ID, cred.ID, ids)
		} else {
			err = h.repo.RevokeWorkspacesInOrganization(ctx, s.org.ID, cred.ID, ids)
		}
	} else {
		raw, ok := identifiers(c, req.Data, "projects")
		if !ok {
			return
		}
		ids := make([]uuid.UUID, 0, len(raw))
		for _, r := range raw {
			id, perr := uuid.Parse(r)
			if perr != nil {
				jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Project not found")
				return
			}
			ids = append(ids, id)
		}
		if grant {
			err = h.repo.GrantProjectsInOrganization(ctx, s.org.ID, cred.ID, ids)
		} else {
			err = h.repo.RevokeProjectsInOrganization(ctx, s.org.ID, cred.ID, ids)
		}
	}
	if err != nil {
		h.writeWriteError(c, err)
		return
	}
	action := "grant"
	if !grant {
		action = "revoke"
	}
	h.record(c, "update", s.org, cred, map[string]any{action + "_" + kind: len(req.Data)})
	c.Status(http.StatusNoContent)
}

func identifiers(c *gin.Context, data []jsonapi.ResourceID, want string) ([]string, bool) {
	ids := make([]string, 0, len(data))
	for i, d := range data {
		if d.Type != want {
			jsonapi.WriteWrongTypeAt(c, fmt.Sprintf("data[%d]", i), want, d.Type)
			return nil, false
		}
		ids = append(ids, d.ID)
	}
	return ids, true
}

func grantIDs(c *gin.Context, ws, projects *jsonapi.ManyRelationship) ([]string, []uuid.UUID, bool) {
	var wsIDs []string
	if ws != nil {
		ids, ok := identifiers(c, ws.Data, "workspaces")
		if !ok {
			return nil, nil, false
		}
		wsIDs = ids
	}
	var projectIDs []uuid.UUID
	if projects != nil {
		raw, ok := identifiers(c, projects.Data, "projects")
		if !ok {
			return nil, nil, false
		}
		projectIDs = make([]uuid.UUID, 0, len(raw))
		for _, r := range raw {
			id, err := uuid.Parse(r)
			if err != nil {
				jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Project not found")
				return nil, nil, false
			}
			projectIDs = append(projectIDs, id)
		}
	}
	return wsIDs, projectIDs, true
}

// apply copies the request's attributes onto cred, validates them for the kind and encrypts a new
// secret. On create a secret is required for the stored kinds. It writes the answer on failure.
func (h *GitCredentialHandler) apply(c *gin.Context, s *gitCredentialScope, cred *models.GitCredential, data *gitCredentialData, create bool) bool {
	a := data.Attributes
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	set(&cred.Name, a.Name)
	set(&cred.Host, a.Host)
	set(&cred.PathPrefix, a.PathPrefix)
	set(&cred.Username, a.Username)
	set(&cred.KnownHosts, a.KnownHosts)
	if a.Global != nil {
		cred.Global = *a.Global
	}
	if rel := data.Relationships.VCSConnection; rel != nil {
		id, ok := jsonapi.RelationshipID(c, rel, "vcs-connection", "vcs-connections")
		if !ok {
			return false
		}
		if id == "" {
			cred.VCSConnectionID = nil
		} else {
			connID, err := uuid.Parse(id)
			if err != nil {
				jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "VCS connection not found")
				return false
			}
			conn, err := h.vcsRepo.GetInOrganization(c.Request.Context(), connID, s.org.ID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "VCS connection not found")
				return false
			}
			if !conn.Narrowable() {
				h.writeWriteError(c, repository.ErrGitCredentialConnectionKind)
				return false
			}
			cred.VCSConnectionID = &connID
		}
	}
	if err := cred.Validate(); err != nil {
		unprocessable(c, "data.attributes", err.Error())
		return false
	}
	secret, field := "", ""
	switch cred.Kind {
	case models.GitCredentialKindHTTPSToken:
		if a.PrivateKey != nil {
			unprocessable(c, "data.attributes.private-key", "only an ssh-key credential has a private key")
			return false
		}
		if a.Token != nil {
			secret, field = strings.TrimSpace(*a.Token), "data.attributes.token"
			if secret == "" {
				unprocessable(c, field, "must not be empty")
				return false
			}
		}
	case models.GitCredentialKindSSHKey:
		if a.Token != nil {
			unprocessable(c, "data.attributes.token", "only an https-token credential has a token")
			return false
		}
		if a.PrivateKey != nil {
			secret, field = *a.PrivateKey, "data.attributes.private-key"
			if err := validPrivateKey(secret); err != nil {
				unprocessable(c, field, err.Error())
				return false
			}
		}
		if err := validKnownHosts(cred.KnownHosts); err != nil {
			unprocessable(c, "data.attributes.known-hosts", err.Error())
			return false
		}
	case models.GitCredentialKindGitHubApp:
		if a.Token != nil || a.PrivateKey != nil {
			unprocessable(c, "data.attributes", "a github-app credential mints its token and stores no secret")
			return false
		}
	}
	if secret != "" {
		enc, err := h.cipher.Encrypt(secret)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to store the secret")
			return false
		}
		cred.EncryptedSecret = enc
	}
	if create && cred.Kind != models.GitCredentialKindGitHubApp && cred.EncryptedSecret == "" {
		if cred.Kind == models.GitCredentialKindSSHKey {
			unprocessable(c, "data.attributes.private-key", "is required")
		} else {
			unprocessable(c, "data.attributes.token", "is required")
		}
		return false
	}
	return true
}

func validPrivateKey(key string) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("must not be empty")
	}
	if _, err := ssh.ParsePrivateKey([]byte(key)); err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return errors.New("must not be protected by a passphrase")
		}
		return errors.New("is not an OpenSSH or PEM private key")
	}
	return nil
}

func validKnownHosts(lines string) error {
	rest := []byte(lines)
	for len(strings.TrimSpace(string(rest))) > 0 {
		_, _, _, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			return errors.New("is not valid OpenSSH known_hosts text")
		}
		rest = next
	}
	return nil
}

func unprocessable(c *gin.Context, pointer, detail string) {
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", pointer+": "+detail)
}

func (h *GitCredentialHandler) writeWriteError(c *gin.Context, err error) {
	if apierror.StateMutationConflict(c, err) {
		return
	}
	switch {
	case errors.Is(err, repository.ErrGitCredentialRetainedGrantOutsideScope):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "A grant to a deleted project or workspace is outside this VCS connection's scope.")
	case errors.Is(err, repository.ErrGitCredentialConnectionNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "VCS connection not found")
	case errors.Is(err, repository.ErrGitCredentialConnectionKind):
		unprocessable(c, "data.relationships.vcs-connection",
			"a github-app credential needs a GitHub App connection, which can mint a token for one repository")
	case errors.Is(err, repository.ErrGitCredentialNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "The credential, or a workspace, project or SSH key it names, was not found in this organization")
	case errors.Is(err, repository.ErrGitCredentialWrongKind):
		unprocessable(c, "data.attributes.id", "names a Git credential that is not an SSH key")
	case errors.Is(err, repository.ErrGitCredentialNameTaken):
		jsonapi.WritePointedErrors(c, http.StatusConflict, jsonapi.TitleConflict, jsonapi.PointedDetail{
			Pointer: "/data/attributes/name",
			Detail:  "Another Git credential in this organization already uses this name.",
		})
	default:
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to save the Git credential")
	}
}

func (h *GitCredentialHandler) recordGrantEdit(c *gin.Context, org *models.Organization, cred *models.GitCredential, changes repository.GitCredentialGrantChanges) {
	if h.recorder == nil {
		return
	}
	meta := audit.RequestMeta(c)
	events := []coreaudit.Event{audit.ResourceEvent("update", "git_credential", cred.ID, cred.Name, nil, audit.Scope{OrganizationID: &org.ID}, meta)}
	// Scope each detail event to its target so the activity feed applies its usual read checks.
	for _, change := range []struct {
		action string
		ids    []string
	}{
		{"grant", changes.GrantedWorkspaces},
		{"revoke", changes.RevokedWorkspaces},
	} {
		for _, id := range change.ids {
			scope := audit.Scope{OrganizationID: &org.ID, WorkspaceID: &id}
			details := map[string]any{"grant_action": change.action}
			events = append(events, audit.ResourceEvent("update", "git_credential", cred.ID, cred.Name, details, scope, meta))
		}
	}
	for _, change := range []struct {
		action string
		ids    []uuid.UUID
	}{
		{"grant", changes.GrantedProjects},
		{"revoke", changes.RevokedProjects},
	} {
		for _, id := range change.ids {
			scope := audit.Scope{OrganizationID: &org.ID, ProjectID: &id}
			details := map[string]any{"grant_action": change.action, "project_id": id.String()}
			events = append(events, audit.ResourceEvent("update", "git_credential", cred.ID, cred.Name, details, scope, meta))
		}
	}
	if err := h.recorder.RecordAll(c.Request.Context(), events); err != nil {
		audit.ReportWriteFailure(c.Request.Context(), "updating Git credential", err)
	}
}

func (h *GitCredentialHandler) record(c *gin.Context, action string, org *models.Organization, cred *models.GitCredential, changes map[string]any) {
	if h.recorder == nil {
		return
	}
	ev := audit.ResourceEvent(action, "git_credential", cred.ID, cred.Name, changes, audit.Scope{OrganizationID: &org.ID}, audit.RequestMeta(c))
	if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
		audit.ReportWriteFailure(c.Request.Context(), action+" git credential", err)
	}
}

func (h *GitCredentialHandler) resource(ctx context.Context, org *models.Organization, cred *models.GitCredential) (jsonapi.Resource[GitCredentialAttributes], error) {
	ws, err := h.repo.WorkspaceGrants(ctx, cred.ID)
	if err != nil {
		return jsonapi.Resource[GitCredentialAttributes]{}, err
	}
	projects, err := h.repo.ProjectGrants(ctx, cred.ID)
	if err != nil {
		return jsonapi.Resource[GitCredentialAttributes]{}, err
	}
	rel := GitCredentialRelationships{
		Organization: jsonapi.ToOne(org.Name, "organizations"),
		Workspaces:   jsonapi.ManyRelationship{Data: make([]jsonapi.ResourceID, 0, len(ws))},
		Projects:     jsonapi.ManyRelationship{Data: make([]jsonapi.ResourceID, 0, len(projects))},
	}
	if cred.VCSConnectionID != nil {
		rel.VCSConnection = jsonapi.ToOne(cred.VCSConnectionID.String(), "vcs-connections")
	}
	for _, id := range ws {
		rel.Workspaces.Data = append(rel.Workspaces.Data, jsonapi.ResourceID{ID: id, Type: "workspaces"})
	}
	for _, id := range projects {
		rel.Projects.Data = append(rel.Projects.Data, jsonapi.ResourceID{ID: id.String(), Type: "projects"})
	}
	return jsonapi.Resource[GitCredentialAttributes]{
		ID:   cred.ID,
		Type: GitCredentialTypeNative,
		Attributes: GitCredentialAttributes{
			Name: cred.Name, Kind: cred.Kind, Host: cred.Host, PathPrefix: cred.PathPrefix,
			Username: cred.Username, KnownHosts: cred.KnownHosts, Global: cred.Global,
			SecretSet: cred.EncryptedSecret != "",
			CreatedAt: jsonapi.FormatTime(cred.CreatedAt), UpdatedAt: jsonapi.FormatTime(cred.UpdatedAt),
		},
		Relationships: rel,
	}, nil
}
