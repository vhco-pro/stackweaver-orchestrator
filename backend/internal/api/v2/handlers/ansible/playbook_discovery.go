// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/backend/internal/services/ansiblefiles"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	corerepo "github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// maxBulkImportEntries caps a single bulk-import request.
const maxBulkImportEntries = 200

const maxPlaybookName = 255

var errPlaybookNameTooLong = fmt.Errorf("name must be at most %d characters", maxPlaybookName)

// playbookNameCandidates returns deterministic name candidates for a playbook
// derived from its file path: the filename stem, then disambiguated with the
// parent directory, the repository name, and finally numeric suffixes. Playbook
// names are unique per project, so collisions (e.g. several site.yml files in
// different directories) are resolved by walking this list. A requested name
// short-circuits derivation and is only disambiguated numerically.
func playbookNameCandidates(filePath, repository, requested string) []string {
	nameWithSuffix := func(name, suffix string) string {
		available := maxPlaybookName - utf8.RuneCountInString(suffix)
		if available < 1 {
			return ""
		}
		runes := []rune(name)
		return string(runes[:min(len(runes), available)]) + suffix
	}
	if requested != "" {
		candidates := []string{requested}
		for i := 2; i <= 9; i++ {
			candidates = append(candidates, nameWithSuffix(requested, fmt.Sprintf("-%d", i)))
		}
		return candidates
	}

	base := path.Base(filePath)
	stem := strings.TrimSuffix(base, path.Ext(base))
	candidates := []string{nameWithSuffix(stem, "")}
	if dir := path.Dir(filePath); dir != "." && dir != "/" {
		if name := nameWithSuffix(stem, " ("+path.Base(dir)+")"); name != "" {
			candidates = append(candidates, name)
		}
	}
	if repository != "" {
		repoName := repository[strings.LastIndex(repository, "/")+1:]
		if name := nameWithSuffix(stem, " ("+repoName+")"); name != "" {
			candidates = append(candidates, name)
		}
	}
	for i := 2; i <= 9; i++ {
		candidates = append(candidates, nameWithSuffix(stem, fmt.Sprintf("-%d", i)))
	}
	return candidates
}

// enqueueInitialSync requests the initial sync of a VCS-backed playbook as a work item, which shows
// the playbook as syncing. Failures are recorded on the playbook rather than returned:
// creation already succeeded and the playbook stays usable (cached-mode runs
// auto-sync on cache miss).
func (h *PlaybookHandler) enqueueInitialSync(playbook *models.AnsiblePlaybook) {
	if playbook.VCSConnectionID == nil || playbook.VCSRepository == "" || h.workItems == nil {
		return
	}
	if _, err := h.workItems.RequestPlaybookSnapshot(context.Background(), playbook, "manual"); err != nil {
		h.setSyncStatus(playbook, "pending", "Auto-sync could not be requested: "+err.Error())
		return
	}
	playbook.LastSyncStatus, playbook.LastSyncError = "syncing", ""
}

// setSyncStatus records a sync status on the playbook row and on the struct the response is
// written from. The row is written by identifier, so the status write changes nothing else on it
// (#927). A failure is logged, because the request the status belongs to has already succeeded
// or failed on its own.
func (h *PlaybookHandler) setSyncStatus(playbook *models.AnsiblePlaybook, status, syncError string) {
	if err := h.playbookRepo.UpdateSyncStatus(playbook.ID, status, syncError); err != nil {
		logger.Warnf("Failed to set the sync status of playbook %s: %v", playbook.ID, err)
		return
	}
	playbook.LastSyncStatus, playbook.LastSyncError = status, syncError
}

// resolveDiscoveryContext validates the org (from the :name path param), the
// caller's permission (manage when write, read otherwise), and the VCS
// connection's ownership. Writes the error response and returns nil on failure.
type discoveryContext struct {
	org       *models.Organization
	conn      *models.VCSConnection
	userID    uuid.UUID
	projectID uuid.UUID
}

func (h *PlaybookHandler) resolveDiscoveryContext(c *gin.Context, connectionID, destination string, write bool) *discoveryContext {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil
	}
	ctx := c.Request.Context()
	hasPermission, err := h.rbacService.UserInOrg(ctx, user.ID, org.ID)
	if err == nil && hasPermission {
		if write {
			hasPermission, err = h.rbacService.CheckOrgManageAnsible(ctx, user.ID, org.ID)
		} else {
			hasPermission, err = h.rbacService.CheckOrgReadAnsible(ctx, user.ID, org.ID)
		}
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking playbook permissions")
		return nil
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to access playbooks in this organization")
		return nil
	}

	connID, err := uuid.Parse(connectionID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
		return nil
	}
	var projectID uuid.UUID
	if write || destination != "" {
		var ok bool
		projectID, ok = h.resolveProjectForOrg(c, org, destination)
		if !ok {
			return nil
		}
	}
	if !write && projectID != uuid.Nil {
		// Like the connection list's project filter, discovery must conceal unreadable grants.
		readable, err := h.rbacService.ProjectReadScope(ctx, user.ID, org.ID)
		if err != nil || !readable.HasProject(projectID) {
			writeDiscoveryConnectionMissing(c)
			return nil
		}
	}
	conn, err := h.vcsConnectionRepo.GetInOrganization(ctx, connID, org.ID)
	if err == nil && !connectionVisibleForDiscovery(ctx, h.rbacService, user.ID, conn) {
		err = gorm.ErrRecordNotFound
	}
	if err == nil && projectID != uuid.Nil {
		conn, err = h.vcsConnectionRepo.OrganizationScope().WithContext(ctx).VCSConnectionForProject(connID, projectID)
	}
	if err != nil {
		writeDiscoveryConnectionMissing(c)
		return nil
	}
	return &discoveryContext{org: org, conn: conn, projectID: projectID, userID: user.ID}
}

func connectionVisibleForDiscovery(ctx context.Context, permissions *rbac.Service, userID uuid.UUID, conn *models.VCSConnection) bool {
	if conn.IsOrganizationScoped() {
		return true
	}
	if manages, err := permissions.CheckOrgManageVCSSettings(ctx, userID, conn.OrganizationID); err == nil && manages {
		return true
	}
	readable, err := permissions.ProjectReadScope(ctx, userID, conn.OrganizationID)
	if err != nil {
		return false
	}
	for _, project := range conn.AllowedProjects {
		if project.OrganizationID == conn.OrganizationID && readable.HasProject(project.ID) {
			return true
		}
	}
	return false
}

func writeDiscoveryConnectionMissing(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "VCS connection not found")
}

// findRegisteredPlaybooks returns the playbooks registered on the given
// connection, repository, and branch, keyed by playbook path. When projectID
// is non-nil, only that project's playbooks are returned (the dedupe scope for
// imports); with uuid.Nil the whole connection is covered (annotation scope -
// if the same path is registered in several projects an arbitrary one wins,
// which is fine for display purposes). The connection match implies the org
// boundary: connections are org-scoped and validated by the caller.
//
// On a GitHub connection the repository name is matched without regard to capitals, as a delivery
// from GitHub is: a playbook stored as Acme/Infra is the one registered for acme/infra, so an import
// does not add it a second time.
func (h *PlaybookHandler) findRegisteredPlaybooks(ctx context.Context, conn *models.VCSConnection, projectID uuid.UUID, repository, branch, repositoryID string, visible func(*models.AnsiblePlaybook) bool) (map[string]*models.AnsiblePlaybook, error) {
	connID := conn.ID
	list := h.playbookRepo.ListByVCSRepositoryAndBranch
	if conn.Provider == models.VCSProviderGitHub {
		list = h.playbookRepo.ListByGitHubRepositoryAndBranch
	}
	var playbooks []models.AnsiblePlaybook
	var err error
	if repositoryID != "" {
		playbooks, err = h.playbookRepo.MatchRepositoryDelivery(ctx, conn.Provider, repository, repositoryID, []uuid.UUID{connID}, branch)
	} else {
		playbooks, err = list(repository, branch)
	}
	if err != nil {
		return nil, err
	}
	registered := make(map[string]*models.AnsiblePlaybook)
	for i := range playbooks {
		pb := &playbooks[i]
		if pb.VCSConnectionID == nil || *pb.VCSConnectionID != connID {
			continue
		}
		if projectID != uuid.Nil && pb.ProjectID != projectID {
			continue
		}
		if visible == nil || visible(pb) {
			if filePath, err := normalizePlaybookPath(pb.PlaybookPath); err == nil {
				registered[filePath] = pb
			}
		}
	}
	return registered, nil
}

// ListPlaybookFiles lists playbook candidate files in a connected repository,
// annotated with whether each is already registered as a playbook in the org.
// GET /api/v2/organizations/:name/ansible/vcs-playbook-files?vcs_connection_id=&repository=&branch=&path=
func (h *PlaybookHandler) ListPlaybookFiles(c *gin.Context) {
	repository := c.Query("repository")
	branch := c.Query("branch")
	scopePath := c.Query("path")
	if repository == "" || !strings.Contains(repository, "/") {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "repository must be in owner/repo format")
		return
	}
	// Branch is required: the file listing, the registered-playbook annotation,
	// and any subsequent import must all refer to the same branch (a silent
	// default would diverge from repositories whose default branch is not it).
	if branch == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "branch is required")
		return
	}

	dc := h.resolveDiscoveryContext(c, c.Query("vcs_connection_id"), c.Query("project_id"), false)
	if dc == nil || !apierror.AllowVCSFileBrowsing(c, dc.conn) {
		return
	}

	if h.providers == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "VCS providers are not configured")
		return
	}
	provider, err := h.providers.GetProvider(dc.conn)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to resolve VCS provider: %v", err))
		return
	}

	ctx := c.Request.Context()
	repositoryID := c.Query("repository-id")
	if repositoryID != "" {
		repository, err = vcs.ResolveRepositoryIdentity(ctx, provider, dc.conn, repositoryID, repository)
		switch {
		case errors.Is(err, vcs.ErrRepositoryIdentityNotFound):
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", err.Error())
			return
		case errors.Is(err, vcs.ErrNoRepositoryLookup):
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
			return
		case err != nil:
			if !apierror.WriteVCSRefusal(c, err) {
				jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "The repository identity could not be confirmed.")
			}
			return
		}
	}
	owner, repo, _ := strings.Cut(repository, "/")
	files, err := provider.ListFiles(ctx, dc.conn, owner, repo, branch, []string{".yml", ".yaml"})
	if err != nil {
		if !apierror.WriteVCSRefusal(c, err) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("listing repository files: %v", err))
		}
		return
	}

	candidates := ansiblefiles.Playbooks(files, scopePath)

	registered, err := h.findRegisteredPlaybooks(ctx, dc.conn, uuid.Nil, repository, branch, repositoryID, func(playbook *models.AnsiblePlaybook) bool {
		if playbook.Project.OrganizationID != dc.org.ID {
			return false
		}
		mayRead, err := h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), dc.userID,
			rbac.ResourceTypeAnsiblePlaybook, playbook.ID.String(), rbac.PermissionAnsiblePlaybookRead, &playbook.ProjectID)
		return err == nil && mayRead
	})
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load registered playbooks")
		return
	}

	// Each candidate is an ansible-playbook-files resource keyed by its path, and a registered
	// one relates to its playbook. The listing is the provider's file tree in one response, so
	// it states no totals and no next page (#858, D5).
	entries := make([]jsonapi.Resource[PlaybookFileAttributes], 0, len(candidates))
	for _, filePath := range candidates {
		entry := jsonapi.Resource[PlaybookFileAttributes]{
			ID:         filePath,
			Type:       "ansible-playbook-files",
			Attributes: PlaybookFileAttributes{Name: path.Base(filePath)},
		}
		if pb, ok := registered[filePath]; ok {
			entry.Attributes.Registered = true
			entry.Relationships = PlaybookFileRelationships{Playbook: jsonapi.ToOne(pb.ID.String(), "ansible-playbooks")}
		}
		entries = append(entries, entry)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, entries, jsonapi.NewProviderListMeta(len(entries)))
}

// playbooksType is the resource type of playbook create and import documents.
const playbooksType = "ansible-playbooks"

// BulkImportRequest is the bulk-import document (#858, D5): one repository and branch, and the
// files to register from it.
type BulkImportRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			ProjectID       string  `json:"project-id"`
			VCSConnectionID string  `json:"vcs-connection-id"`
			Repository      string  `json:"repository"`
			VCSRepositoryID *string `json:"vcs-repository-id,omitempty"`
			Branch          string  `json:"branch"`
			SourceMode      string  `json:"source-mode"`
			Playbooks       []struct {
				Path string `json:"path"`
				Name string `json:"name"`
			} `json:"playbooks"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *BulkImportRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// importOnePlaybook finds or creates a single playbook for (project, connection,
// repository, branch, path). Returns the playbook, whether it was created, and
// an error. Name collisions within the project are resolved by walking the
// deterministic candidate list and retrying on unique-constraint violations.
func (h *PlaybookHandler) importOnePlaybook(
	ctx context.Context,
	registered map[string]*models.AnsiblePlaybook,
	projectID uuid.UUID, connID uuid.UUID,
	binding *vcs.RepositoryBinding, branch, filePath, requestedName, sourceMode string,
) (*models.AnsiblePlaybook, bool, error) {
	filePath, err := normalizePlaybookPath(strings.TrimSpace(filePath))
	if err != nil {
		return nil, false, err
	}
	if existing, ok := registered[filePath]; ok && existing.ProjectID == projectID {
		return existing, false, nil
	}

	if utf8.RuneCountInString(requestedName) > maxPlaybookName {
		return nil, false, errPlaybookNameTooLong
	}
	if err := ansible.CheckSourceLocationLengths(ansible.SentValue{}, ansible.SentValue{},
		ansible.SentValue{Attribute: "path", Value: &filePath}); err != nil {
		return nil, false, err
	}

	var lastErr error
	for _, name := range playbookNameCandidates(filePath, binding.ConfiguredName, requestedName) {
		playbook := &models.AnsiblePlaybook{
			ProjectID:            projectID,
			Name:                 name,
			VCSConnectionID:      &connID,
			VCSRepository:        binding.ConfiguredName,
			VCSRepositoryID:      binding.ID,
			VCSRepositoryCurrent: binding.CurrentName,
			VCSBranch:            branch,
			PlaybookPath:         filePath,
			SourceMode:           normalizeSourceMode(sourceMode),
		}
		err := h.playbookRepo.CreateWithVCSConnection(ctx, playbook)
		if err == nil {
			registered[filePath] = playbook
			h.enqueueInitialSync(playbook) //nolint:contextcheck // the sync outlives the request that asked for it
			return playbook, true, nil
		}
		// corerepo, not repository: this function's `repository` parameter is a VCS repo name and
		// would shadow the package.
		if !corerepo.IsUniqueViolation(err) {
			return nil, false, err
		}
		lastErr = err
	}
	return nil, false, fmt.Errorf("could not find an available name: %w", lastErr)
}

// discoveredSourceFits answers 422 at a repository or branch that a registered playbook could not
// store, and reports whether both fit. A bulk import names them once for every row.
func discoveredSourceFits(c *gin.Context, repository, branch string) bool {
	refused := ansible.RefusedFields(ansible.CheckSourceLocationLengths(
		ansible.SentValue{Attribute: "repository", Value: &repository},
		ansible.SentValue{Attribute: "branch", Value: &branch},
		ansible.SentValue{}))
	if len(refused) == 0 {
		return true
	}
	jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
	return false
}

// BulkImportPlaybooks registers many playbooks from one repository in one call.
// POST /api/v2/organizations/:name/ansible/playbooks/actions/bulk-import
func (h *PlaybookHandler) BulkImportPlaybooks(c *gin.Context) {
	var body BulkImportRequest
	if !jsonapi.BindDocument(c, &body, playbooksType) {
		return
	}
	req := body.Data.Attributes
	if len(req.Playbooks) == 0 || len(req.Playbooks) > maxBulkImportEntries {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", fmt.Sprintf("playbooks must contain between 1 and %d entries", maxBulkImportEntries))
		return
	}
	if req.Repository == "" || req.Branch == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "repository (owner/repo) and branch are required")
		return
	}

	dc := h.resolveDiscoveryContext(c, req.VCSConnectionID, req.ProjectID, true)
	if dc == nil {
		return
	}
	if !discoveredSourceFits(c, req.Repository, req.Branch) {
		return
	}

	if dc.conn.Provider == models.VCSProviderGit {
		if !validateGitSource(c, dc.conn, req.Repository, req.Branch) {
			return
		}
	} else if !strings.Contains(req.Repository, "/") {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "repository must be in owner/repo form")
		return
	}

	binding, ok := vcsbinding.Resolve(c, h.providers, dc.conn, req.Repository, req.VCSRepositoryID)
	if !ok {
		return
	}
	var repositoryID string
	if binding.ID != nil {
		repositoryID = *binding.ID
	}
	registered, err := h.findRegisteredPlaybooks(c.Request.Context(), dc.conn, dc.projectID, req.Repository, req.Branch, repositoryID, nil)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load registered playbooks")
		return
	}

	// The playbooks that exist afterwards, created and skipped alike, are the resources; the
	// tallies and the rows that failed are the outcome around them (#858, D1).
	playbooks := make([]jsonapi.Resource[PlaybookAttributes], 0, len(req.Playbooks))
	meta := BulkImportMeta{FailedRows: []BulkImportFailure{}}
	for _, entry := range req.Playbooks {
		playbook, wasCreated, err := h.importOnePlaybook(c.Request.Context(), registered, dc.projectID, dc.conn.ID, binding, req.Branch, entry.Path, entry.Name, req.SourceMode)
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			writeDiscoveryConnectionMissing(c)
			return
		case err != nil:
			meta.Failed++
			meta.FailedRows = append(meta.FailedRows, BulkImportFailure{Path: entry.Path, Error: err.Error()})
			continue
		case wasCreated:
			meta.Created++
		default:
			meta.Skipped++
		}
		playbooks = append(playbooks, h.playbookResponse(c.Request.Context(), playbook))
	}

	if meta.Created > 0 {
		// Webhook registration is per-repository, not per-playbook: once per import.
		h.maybeRegisterADOWebhook(dc.conn, req.Repository)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, playbooks, meta)
}

// FindOrCreateRequest is the find-or-create document (#858, D5): the bulk import's attributes
// for a single file.
type FindOrCreateRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			ProjectID       string  `json:"project-id"`
			VCSConnectionID string  `json:"vcs-connection-id"`
			Repository      string  `json:"repository"`
			VCSRepositoryID *string `json:"vcs-repository-id,omitempty"`
			Branch          string  `json:"branch"`
			Path            string  `json:"path"`
			Name            string  `json:"name"`
			SourceMode      string  `json:"source-mode"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *FindOrCreateRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// FindOrCreatePlaybook returns the playbook registered for (project, connection,
// repository, branch, path), creating it when absent. 200 with the existing
// playbook, 201 when created.
// POST /api/v2/organizations/:name/ansible/playbooks/actions/find-or-create
func (h *PlaybookHandler) FindOrCreatePlaybook(c *gin.Context) {
	var body FindOrCreateRequest
	if !jsonapi.BindDocument(c, &body, playbooksType) {
		return
	}
	req := body.Data.Attributes
	if req.Repository == "" || req.Path == "" || req.Branch == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "repository (owner/repo), branch, and path are required")
		return
	}

	if _, err := normalizePlaybookPath(strings.TrimSpace(req.Path)); err != nil {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "path", err.Error())
		return
	}

	dc := h.resolveDiscoveryContext(c, req.VCSConnectionID, req.ProjectID, true)
	if dc == nil {
		return
	}
	if !discoveredSourceFits(c, req.Repository, req.Branch) {
		return
	}

	if dc.conn.Provider == models.VCSProviderGit {
		if !validateGitSource(c, dc.conn, req.Repository, req.Branch) {
			return
		}
	} else if !strings.Contains(req.Repository, "/") {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "repository must be in owner/repo form")
		return
	}

	binding, ok := vcsbinding.Resolve(c, h.providers, dc.conn, req.Repository, req.VCSRepositoryID)
	if !ok {
		return
	}
	var repositoryID string
	if binding.ID != nil {
		repositoryID = *binding.ID
	}
	registered, err := h.findRegisteredPlaybooks(c.Request.Context(), dc.conn, dc.projectID, req.Repository, req.Branch, repositoryID, nil)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load registered playbooks")
		return
	}

	playbook, wasCreated, err := h.importOnePlaybook(c.Request.Context(), registered, dc.projectID, dc.conn.ID, binding, req.Branch, req.Path, req.Name, req.SourceMode)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeDiscoveryConnectionMissing(c)
		return
	}
	if errors.Is(err, errPlaybookNameTooLong) {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", err.Error())
		return
	}
	if refused := ansible.RefusedFields(err); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Registering the playbook: %v", err))
		return
	}
	if wasCreated {
		// Webhook registration is per-repository: once per request, not per loop.
		h.maybeRegisterADOWebhook(dc.conn, req.Repository)
	}

	status := http.StatusOK
	if wasCreated {
		status = http.StatusCreated
	}
	jsonapi.WriteDocumentMeta(c, status, h.playbookResponse(c.Request.Context(), playbook), FindOrCreateMeta{Created: wasCreated})
}

// resolveProjectForOrg parses and validates an optional project ID against the
// org, falling back to the organization's default project. Writes the error
// response and returns false on failure.
func (h *PlaybookHandler) resolveProjectForOrg(c *gin.Context, org *models.Organization, projectIDStr string) (uuid.UUID, bool) {
	if projectIDStr != "" {
		pid, err := uuid.Parse(projectIDStr)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
			return uuid.Nil, false
		}
		project, err := h.projectRepo.GetByID(pid)
		if err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to this organization")
			return uuid.Nil, false
		}
		return pid, true
	}
	if org.DefaultProjectID == nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Organization must have at least one project to create playbooks")
		return uuid.Nil, false
	}
	return *org.DefaultProjectID, true
}
