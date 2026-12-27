// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/knownhosts"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"gorm.io/gorm"
)

const (
	gitTestsType    = "vcs-connection-tests"
	gitHostKeysType = "vcs-host-keys"
)

type gitConnectionAPI struct {
	repo     *repository.GitRemoteRepository
	provider *vcs.GitProvider
	recorder coreaudit.Recorder

	mu              sync.Mutex
	active          int
	perOrg          map[uuid.UUID]int
	scans           map[uuid.UUID][]time.Time
	lastScanCleanup time.Time
}

// SetGenericGit wires the Generic Git endpoints to the registry's network policy.
func (h *VCSConnectionHandlerV2) SetGenericGit(repo *repository.GitRemoteRepository, recorder coreaudit.Recorder) {
	provider, err := h.vcsRegistry.GetProvider(&models.VCSConnection{Provider: models.VCSProviderGit})
	if err != nil {
		return
	}
	h.git = &gitConnectionAPI{
		repo: repo, provider: provider.(*vcs.GitProvider), recorder: recorder,
		perOrg: make(map[uuid.UUID]int), scans: make(map[uuid.UUID][]time.Time),
	}
}

// admit limits simultaneous probes across all routes, with a separate scan limit per organization.
func (g *gitConnectionAPI) admit(c *gin.Context, orgID uuid.UUID, scan bool) func() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active >= 32 || g.perOrg[orgID] >= 4 {
		c.Header("Retry-After", "1")
		jsonapi.WriteError(c, http.StatusTooManyRequests, "Too Many Requests", "Wait for a Git request to finish and try again.")
		return nil
	}
	if scan {
		now := time.Now()
		cutoff := now.Add(-time.Minute)
		if now.Sub(g.lastScanCleanup) >= time.Minute {
			for id, scans := range g.scans {
				if !scans[len(scans)-1].After(cutoff) {
					delete(g.scans, id)
				}
			}
			g.lastScanCleanup = now
		}
		recent := g.scans[orgID]
		for len(recent) > 0 && !recent[0].After(cutoff) {
			recent = recent[1:]
		}
		if len(recent) >= 10 {
			c.Header("Retry-After", "60")
			jsonapi.WriteError(c, http.StatusTooManyRequests, "Too Many Requests", "Wait before scanning for more Git host keys.")
			return nil
		}
		g.scans[orgID] = append(recent, now)
	}
	g.active++
	g.perOrg[orgID]++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.active--
		g.perOrg[orgID]--
		if g.perOrg[orgID] == 0 {
			delete(g.perOrg, orgID)
		}
	}
}

// GitConnectionCreateAttributes are the fields accepted for a Generic Git connection.
type GitConnectionCreateAttributes struct {
	URL            string `json:"url"`
	AuthMethod     string `json:"auth-method"`
	Username       string `json:"username"`
	Token          string `json:"token,omitempty"`
	PrivateKey     string `json:"private-key,omitempty"`
	Passphrase     string `json:"passphrase,omitempty"`
	GenerateKey    bool   `json:"generate-key,omitempty"`
	KnownHosts     string `json:"known-hosts"`
	CACertificate  string `json:"ca-certificate"`
	TestRepository string `json:"test-repository"`
}

// GitConnectionReadAttributes includes only public configuration.
type GitConnectionReadAttributes struct {
	URL              string  `json:"url"`
	AuthMethod       string  `json:"auth-method"`
	Username         string  `json:"username"`
	PublicKey        string  `json:"public-key"`
	PendingPublicKey string  `json:"pending-public-key"`
	VerifiedAt       *string `json:"verified-at"`
	KnownHosts       string  `json:"known-hosts"`
	CACertificate    string  `json:"ca-certificate"`
}

func gitConnectionResource(conn *models.VCSConnection, remote *models.VCSConnectionGitRemote) jsonapi.Resource[VCSConnectionAttributes] {
	resource := vcsConnectionResource(conn, conn.OrganizationID)
	resource.Attributes.GitConnectionReadAttributes = &GitConnectionReadAttributes{
		URL: remote.URL, AuthMethod: remote.AuthMethod, Username: remote.Username,
		PublicKey: remote.PublicKey, PendingPublicKey: remote.PendingPublicKey,
		VerifiedAt: jsonapi.FormatTimePtr(remote.VerifiedAt), KnownHosts: remote.KnownHosts, CACertificate: remote.CACertificate,
	}
	return resource
}

func (h *VCSConnectionHandlerV2) readVCSConnectionResource(c *gin.Context, conn *models.VCSConnection) (jsonapi.Resource[VCSConnectionAttributes], bool) {
	if conn.Provider != models.VCSProviderGit {
		return vcsConnectionResource(conn, conn.OrganizationID), true
	}
	remote, ok := h.readGitRemote(c, conn)
	if !ok {
		return jsonapi.Resource[VCSConnectionAttributes]{}, false
	}
	return gitConnectionResource(conn, remote), true
}

func (h *VCSConnectionHandlerV2) readGitRemote(c *gin.Context, conn *models.VCSConnection) (*models.VCSConnectionGitRemote, bool) {
	if h.git == nil {
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Generic Git is unavailable.")
		return nil, false
	}
	remote, err := h.git.repo.Get(c.Request.Context(), conn.OrganizationID, conn.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not read the Git connection settings.")
		return nil, false
	}
	return remote, true
}

func (h *VCSConnectionHandlerV2) authorizeGitAdminKey(c *gin.Context, orgID uuid.UUID) bool {
	return middleware.AuthorizeTokenOrgAdmin(c, orgID, func(ctx context.Context) (bool, error) {
		user, err := h.authService.GetUserFromContext(c)
		if err != nil || h.rbacService == nil {
			return false, err
		}
		return h.rbacService.CheckOrgManageVCSSettings(ctx, user.ID, orgID)
	})
}

func (h *VCSConnectionHandlerV2) createGenericGit(c *gin.Context, orgID uuid.UUID, req CreateVCSConnectionAttributes) {
	if h.git == nil || !h.git.repo.CanStoreCredentials() {
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Generic Git connections require an encryption key.")
		return
	}
	name := strings.TrimSpace(req.AccountName)
	if name == "" || len(name) > 255 || strings.ContainsFunc(name, unicode.IsControl) ||
		req.AccessToken != "" || req.RefreshToken != "" || req.TokenExpiresAt != "" {
		gitValidationError(c, "Use a connection name and the credential fields for Generic Git.")
		return
	}
	address, err := gitremote.ParseAddress(req.URL)
	if err != nil {
		gitValidationError(c, gitValidationDetail(err))
		return
	}
	if len(address.String()) > 255 {
		gitValidationError(c, "The Git server address is longer than 255 characters.")
		return
	}
	remote, secret, err := gitCreateSettings(address, req.GitConnectionCreateAttributes)
	if err != nil {
		gitValidationError(c, gitValidationDetail(err))
		return
	}
	_, err = h.vcsConnectionRepo.GetByOrganizationProviderAndAccount(orgID, models.VCSProviderGit, name)
	if err == nil {
		writeGitNameConflict(c)
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not check the Git connection name.")
		return
	}
	done := h.git.admit(c, orgID, false)
	if done == nil {
		return
	}
	defer done()
	ctx := c.Request.Context()
	if req.GenerateKey {
		if err := h.git.provider.CheckAddress(ctx, address); err != nil {
			writeGitProbeError(c, http.StatusUnprocessableEntity, err)
			return
		}
	} else {
		if _, err := h.git.provider.Probe(ctx, remote, secret, req.TestRepository, "refs/heads/"); err != nil {
			writeGitProbeError(c, http.StatusUnprocessableEntity, err)
			return
		}
		now := time.Now()
		remote.VerifiedAt = &now
	}
	conn := &models.VCSConnection{OrganizationID: orgID, AccountName: name}
	if err := h.git.repo.Create(ctx, conn, remote, secret); err != nil {
		if repository.IsUniqueViolation(err) {
			writeGitNameConflict(c)
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not save the Git connection.")
		return
	}
	h.git.record(c, "create", conn, nil)
	jsonapi.WriteDocument(c, http.StatusCreated, gitConnectionResource(conn, remote))
}

func gitCreateSettings(address gitremote.Address, req GitConnectionCreateAttributes) (*models.VCSConnectionGitRemote, string, error) {
	if req.GenerateKey {
		if req.TestRepository != "" {
			return nil, "", errors.New("test the connection after installing the generated key")
		}
	} else if err := gitremote.CheckRepository(req.TestRepository); err != nil {
		return nil, "", err
	}

	remote := &models.VCSConnectionGitRemote{URL: address.String(), AuthMethod: req.AuthMethod}
	switch address.Transport {
	case gitremote.HTTPS:
		if req.KnownHosts != "" || req.GenerateKey || req.PrivateKey != "" || req.Passphrase != "" {
			return nil, "", errors.New("use SSH to connect with keys")
		}
		var err error
		remote.CACertificate, err = gitCertificateBundle(req.CACertificate)
		if err != nil {
			return nil, "", err
		}
		switch req.AuthMethod {
		case models.GitAuthToken:
			if req.Token == "" || strings.ContainsFunc(req.Token, unicode.IsControl) || !validGitUsername(req.Username) {
				return nil, "", errors.New("enter a token and a valid user name")
			}
			remote.Username = req.Username
			if remote.Username == "" {
				remote.Username = "git"
			}
			return remote, req.Token, nil
		case models.GitAuthNone:
			if req.Username == "" && req.Token == "" {
				return remote, "", nil
			}
		}
		return nil, "", errors.New("use token or no authentication with an HTTPS address")
	case gitremote.SSH:
		if req.AuthMethod != models.GitAuthSSHKey || req.CACertificate != "" || req.Token != "" || req.Username != "" {
			return nil, "", errors.New("use SSH key authentication with an SSH address")
		}
		trusted, err := gitKnownHosts(address, req.KnownHosts, true)
		if err != nil {
			return nil, "", err
		}
		var key gitremote.Key
		if req.GenerateKey && (req.PrivateKey != "" || req.Passphrase != "") {
			return nil, "", errors.New("choose either a generated key or an existing private key")
		}
		if req.GenerateKey {
			key, err = gitremote.GenerateKey()
		} else {
			key, err = gitremote.ParseKey(req.PrivateKey, req.Passphrase)
		}
		if err != nil {
			return nil, "", err
		}
		remote.KnownHosts, remote.PublicKey = trusted, key.Public
		return remote, key.Private, nil
	default:
		return nil, "", errors.New("use an HTTPS or SSH address")
	}
}

func validGitUsername(username string) bool {
	return !strings.Contains(username, ":") && !strings.ContainsFunc(username, unicode.IsControl)
}

func gitCertificateBundle(bundle string) (string, error) {
	if bundle == "" {
		return "", nil
	}
	certificates, err := gitremote.ParseCertificates(bundle)
	if err != nil {
		return "", err
	}
	var clean strings.Builder
	for _, certificate := range certificates {
		if err := pem.Encode(&clean, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}); err != nil {
			return "", errors.New("the certificate could not be encoded")
		}
	}
	return clean.String(), nil
}

func gitKnownHosts(address gitremote.Address, lines string, useBuiltIn bool) (string, error) {
	if useBuiltIn && lines == "" {
		lines, _ = knownhosts.BuiltIn(address.Host, address.Port)
	}
	keys, err := knownhosts.Parse(lines, address.Host, address.Port)
	if err != nil {
		return "", err
	}
	return keys.Lines(knownhosts.Name(address.Host, address.Port)), nil
}

func writeGitNameConflict(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", "A Generic Git connection already uses this name.")
}

// bindGitSecretDocument keeps decoding errors from quoting credential fields.
func bindGitSecretDocument(c *gin.Context, req jsonapi.TypedDocument) bool {
	if err := c.ShouldBindJSON(req); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			jsonapi.WriteBodyTooLarge(c)
		} else {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Send a valid vcs-connections document.")
		}
		return false
	}
	if kind, present := req.PrimaryType(); !present || kind != vcsConnectionsType {
		jsonapi.WriteDocumentRequired(c, vcsConnectionsType)
		return false
	}
	return true
}

func gitValidationError(c *gin.Context, detail string) {
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Git Connection", detail)
}

func gitValidationDetail(err error) string {
	detail := err.Error()
	if detail == "" {
		return detail
	}
	first, size := utf8.DecodeRuneInString(detail)
	detail = string(unicode.ToUpper(first)) + detail[size:]
	if !strings.HasSuffix(detail, ".") {
		detail += "."
	}
	return detail
}

func gitProbeClass(err error) string {
	if class := gitremote.Class(err); class != "" {
		return class
	}
	return vcs.ErrorClass(err)
}

func writeGitProbeError(c *gin.Context, status int, err error) {
	class := gitProbeClass(err)
	jsonapi.WriteCodedError(c, status, class, "Git Server Unavailable", gitremote.Sentence(class))
}

func (g *gitConnectionAPI) record(c *gin.Context, action string, conn *models.VCSConnection, changes map[string]any) {
	if g.recorder == nil {
		return
	}
	ev := audit.ResourceEvent(action, "vcs_connection", conn.ID.String(), conn.AccountName, changes,
		audit.Scope{OrganizationID: &conn.OrganizationID}, audit.RequestMeta(c))
	if err := g.recorder.Record(c.Request.Context(), ev); err != nil {
		audit.ReportWriteFailure(c.Request.Context(), "recording a Git connection change", err)
	}
}

// GitConnectionActionRequest identifies the repository to probe with a connection.
type GitConnectionActionRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			Repository string `json:"repository"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *GitConnectionActionRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// GitConnectionTestAttributes is the safe summary of a repository probe.
type GitConnectionTestAttributes struct {
	Status        string `json:"status"`
	ErrorClass    string `json:"error-class"`
	DefaultBranch string `json:"default-branch"`
	BranchCount   int    `json:"branch-count"`
}

func writeGitTest(c *gin.Context, conn *models.VCSConnection, refs *gitremote.Refs, err error) {
	attributes := GitConnectionTestAttributes{Status: "ok"}
	if err != nil {
		attributes.Status = "failed"
		attributes.ErrorClass = gitProbeClass(err)
	} else {
		attributes.DefaultBranch = refs.Head
		attributes.BranchCount = len(refs.List)
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[GitConnectionTestAttributes]{
		Type: gitTestsType, ID: conn.ID.String(), Attributes: attributes,
	})
}

func (h *VCSConnectionHandlerV2) requireManagedGit(c *gin.Context) (*models.VCSConnection, *models.VCSConnectionGitRemote, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
		return nil, nil, false
	}
	conn, err := h.vcsConnectionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "VCS connection not found")
		return nil, nil, false
	}
	if !h.authorizeGitAdminKey(c, conn.OrganizationID) ||
		!authorizeManageVCSSettings(c, h.authService, h.rbacService, conn.OrganizationID, "VCS connection not found") {
		return nil, nil, false
	}
	if conn.Provider != models.VCSProviderGit {
		gitValidationError(c, "This operation requires a Generic Git connection.")
		return nil, nil, false
	}
	remote, ok := h.readGitRemote(c, conn)
	return conn, remote, ok
}

// TestGenericGit probes the active credential and stamps the tested configuration on success.
func (h *VCSConnectionHandlerV2) TestGenericGit(c *gin.Context) {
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
	done := h.git.admit(c, conn.OrganizationID, false)
	if done == nil {
		return
	}
	defer done()
	secret, err := h.git.repo.Secret(remote, false)
	if err != nil {
		writeGitTest(c, conn, nil, err)
		return
	}
	ctx := c.Request.Context()
	refs, err := h.git.provider.Probe(ctx, remote, secret, repo, "refs/heads/")
	if err == nil {
		err = h.git.repo.MarkVerified(ctx, remote, time.Now())
	}
	writeGitTest(c, conn, refs, err)
}

// ListGenericGitBranches lists branches for a repository path of any depth.
func (h *VCSConnectionHandlerV2) ListGenericGitBranches(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
		return
	}
	conn, err := h.vcsConnectionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "VCS connection not found")
		return
	}
	if !h.authorizeVCSConnectionRead(c, conn) {
		return
	}
	if conn.Provider != models.VCSProviderGit {
		jsonapi.WriteError(c, http.StatusNotImplemented, "Not Implemented", "Use the branch route for this connection's provider.")
		return
	}
	repo := c.Query("repository")
	if err := gitremote.CheckRepository(repo); err != nil {
		gitValidationError(c, err.Error())
		return
	}
	if h.git == nil {
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Generic Git is unavailable.")
		return
	}
	done := h.git.admit(c, conn.OrganizationID, false)
	if done == nil {
		return
	}
	defer done()
	page, perPage := pagination.Parse(c, 30)
	perPage = min(perPage, 100)
	branches, err := h.git.provider.ListBranches(c.Request.Context(), conn, "", repo, page, perPage)
	if err != nil {
		writeGitProbeError(c, http.StatusUnprocessableEntity, err)
		return
	}
	writeVCSBranches(c, page, perPage, branches)
}

// GitHostKeyScanRequest names an SSH server.
type GitHostKeyScanRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			URL string `json:"url"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *GitHostKeyScanRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type GitHostKeyFingerprint struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

type GitHostKeyScanAttributes struct {
	KnownHosts string                  `json:"known-hosts"`
	Keys       []GitHostKeyFingerprint `json:"keys"`
}

// ScanGitHostKeys reads keys without authenticating or saving them.
func (h *VCSConnectionHandlerV2) ScanGitHostKeys(c *gin.Context) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	if !h.authorizeGitAdminKey(c, org.ID) ||
		!authorizeManageVCSSettings(c, h.authService, h.rbacService, org.ID, "Organization not found") {
		return
	}
	var body GitHostKeyScanRequest
	if !jsonapi.BindDocument(c, &body, gitHostKeysType) {
		return
	}
	address, err := gitremote.ParseAddress(body.Data.Attributes.URL)
	if err != nil || address.Transport != gitremote.SSH {
		gitValidationError(c, "Enter an SSH address to scan its host keys.")
		return
	}
	if h.git == nil {
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Generic Git is unavailable.")
		return
	}
	done := h.git.admit(c, org.ID, true)
	if done == nil {
		return
	}
	defer done()
	keys, err := h.git.provider.ScanHostKeys(c.Request.Context(), address)
	if err != nil {
		writeGitProbeError(c, http.StatusUnprocessableEntity, err)
		return
	}
	lines := make([]string, 0, len(keys))
	attributes := GitHostKeyScanAttributes{Keys: make([]GitHostKeyFingerprint, 0, len(keys))}
	for _, key := range keys {
		lines = append(lines, key.Line)
		attributes.Keys = append(attributes.Keys, GitHostKeyFingerprint{Type: key.Type, Fingerprint: key.Fingerprint})
	}
	attributes.KnownHosts = strings.Join(lines, "\n")
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[GitHostKeyScanAttributes]{
		Type: gitHostKeysType, ID: knownhosts.Name(address.Host, address.Port), Attributes: attributes,
	})
}
