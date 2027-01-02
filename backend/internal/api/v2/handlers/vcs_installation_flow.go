// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

// The installation flow: the steps of connecting a VCS provider's app that a signed-in person
// drives from the organization's VCS settings, all mounted on the authenticated
// orgVCSConnections group. They answer JSON:API like every other handler (#858, D12): the three
// URL-issuing steps answer the URL as meta alone, and the GitHub listing and completion take a
// vcs-connections document. The Azure DevOps completion, which the SPA posts for the signed-in
// person, and the webhook receivers, which a provider calls on an unauthenticated root group,
// stay in vcs_app_installation.go, the protocol file the writer guard exempts.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsidentity"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// gitHubInstallStateRefusal is the answer to a GitHub App installation authorized or completed
// without the state the step before issued to this caller for this organization, whichever part
// of the state is wrong. It is shaped like the permission refusal and does not say which check
// failed.
var gitHubInstallStateRefusal = fmt.Sprintf("This GitHub installation cannot be completed here. Connect GitHub again from the organization's VCS settings and finish the installation within %d minutes, signed in as the person who started it.", int(oauthStateTTL.Minutes()))

// gitHubAuthorizationRefusal answers a completion GitHub did not authorize: no code, or one
// GitHub would not exchange.
const gitHubAuthorizationRefusal = "GitHub did not confirm your authorization of the GitHub App. Connect GitHub again from the organization's VCS settings and authorize the app when GitHub asks."

// gitHubInstallationAccessRefusal answers a completion for an installation the person who
// authorized the App cannot access at GitHub.
const gitHubInstallationAccessRefusal = "The GitHub account you authorized cannot access this installation of the GitHub App. Connect again as an owner of the organization it is on, or as the person whose account it is on, or install the app on an account you own."

// gitHubInstallationAdminRefusal answers a completion for an installation on an account the
// person who authorized the App does not administer.
const gitHubInstallationAdminRefusal = "Connecting this installation takes an owner of the GitHub organization it is on, or the person whose account it is on. Ask an owner to connect it, or install the app on an account you own and connect again."

// gitHubMembershipNotReadable answers a completion for an installation on an organization that
// does not let the App read the person's role there.
const gitHubMembershipNotReadable = "GitHub did not let the app read your role in the organization this installation is on. Give the GitHub App the Organization permission Members: Read-only, have an organization owner approve it on the installation, then connect again. If the organization uses SAML single sign-on, sign in to it at GitHub first."

// gitHubAuthorizedPath is the SPA page GitHub returns to after a person authorizes the App. It
// must be registered as a callback URL of the App.
const gitHubAuthorizedPath = "/vcs/github/authorized"

// mintGitHubInstallState issues the state a GitHub App installation for orgName, started by
// userID, is completed with. The payload is "orgName|returnPath|userID|nonce". The organization
// and return path come first and stay readable, because the page GitHub sends the browser back
// to reads them to know where to complete and where to go next. Returns "" when state signing
// is not configured.
func mintGitHubInstallState(orgName, returnPath string, userID uuid.UUID) string {
	return mintGitHubInstallStateFor(orgName, url.QueryEscape(returnPath), userID)
}

// mintGitHubInstallStateFor is mintGitHubInstallState for a return path already escaped, as an
// earlier state carries it.
func mintGitHubInstallStateFor(orgName, escapedReturn string, userID uuid.UUID) string {
	payload := strings.Join([]string{orgName, escapedReturn, userID.String(), uuid.NewString()}, "|")
	return mintOAuthState(stateGitHubAppInstall, payload)
}

// readGitHubInstallState returns the escaped return path of a state mintGitHubInstallState
// issued, not yet expired, for orgName and to userID; ok is false for any other state.
func readGitHubInstallState(state, orgName string, userID uuid.UUID) (escapedReturn string, ok bool) {
	payload, ok := verifyOAuthState(stateGitHubAppInstall, state)
	if !ok {
		return "", false
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 4 || parts[0] != orgName || parts[2] != userID.String() {
		return "", false
	}
	return parts[1], true
}

// mintGitHubAuthorizeState issues the state the person's authorization of the App comes back
// with, for installationID of orgName. The payload is
// "orgName|returnPath|userID|installationID|nonce", the organization and return path first and
// readable for the page GitHub returns to, as in the install state.
func mintGitHubAuthorizeState(orgName, escapedReturn string, userID uuid.UUID, installationID string) string {
	payload := strings.Join([]string{orgName, escapedReturn, userID.String(), installationID, uuid.NewString()}, "|")
	return mintOAuthState(stateGitHubAppAuthorize, payload)
}

// verifyGitHubAuthorizeState reports whether state is one mintGitHubAuthorizeState issued, not
// yet expired, for installationID of orgName and to userID.
func verifyGitHubAuthorizeState(state, orgName string, userID uuid.UUID, installationID string) bool {
	payload, ok := verifyOAuthState(stateGitHubAppAuthorize, state)
	if !ok {
		return false
	}
	parts := strings.Split(payload, "|")
	return len(parts) == 5 && parts[0] == orgName && parts[2] == userID.String() && parts[3] == installationID
}

// gitHubChooseStateMarker is the fourth field of a choose state, which tells the page GitHub
// returns to that there is no installation yet. An installation id is a number, so it is no id.
const gitHubChooseStateMarker = "choose"

// mintGitHubChooseState issues the state of the authorization that lists, for orgName, the
// installations userID administers. The payload is "orgName|returnPath|userID|choose|nonce".
func mintGitHubChooseState(orgName, returnPath string, userID uuid.UUID) string {
	payload := strings.Join([]string{orgName, url.QueryEscape(returnPath), userID.String(), gitHubChooseStateMarker, uuid.NewString()}, "|")
	return mintOAuthState(stateGitHubAppChoose, payload)
}

// readGitHubChooseState returns the escaped return path and the nonce of a state
// mintGitHubChooseState issued, not yet expired, for orgName and to userID.
func readGitHubChooseState(state, orgName string, userID uuid.UUID) (escapedReturn, nonce string, ok bool) {
	payload, ok := verifyOAuthState(stateGitHubAppChoose, state)
	if !ok {
		return "", "", false
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 5 || parts[0] != orgName || parts[2] != userID.String() || parts[3] != gitHubChooseStateMarker {
		return "", "", false
	}
	return parts[1], parts[4], true
}

// validGitHubInstallationID reports whether id has the shape of a GitHub installation id, a
// positive integer, so that it is safe in a URL path and a state.
func validGitHubInstallationID(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == id
}

// azureDevOpsInstallStateRefusal is the answer to an Azure DevOps authorization completed by
// someone other than the person who started it, or a second time.
var azureDevOpsInstallStateRefusal = fmt.Sprintf("This Azure DevOps connection cannot be completed here. Connect Azure DevOps again from the organization's VCS settings and finish within %d minutes, signed in as the person who started it.", int(oauthStateTTL.Minutes()))

// The answers to an Azure DevOps completion that Microsoft or Azure DevOps did not let through.
// The server log has the status and error code they gave.
const (
	azureDevOpsUnavailableDetail    = "Microsoft or Azure DevOps could not be reached, or is limiting requests. Connect Azure DevOps again in a few minutes."
	azureDevOpsAuthorizationRefusal = "Microsoft did not accept the authorization. Connect Azure DevOps again from the organization's VCS settings."
	azureDevOpsAccessRefusal        = "The Microsoft account you authorized cannot access this Azure DevOps organization. Check the organization's name, and connect again with an account that belongs to it."
	azureDevOpsIdentityInactive     = "Your Azure DevOps identity is not active in this organization yet. Sign in to https://dev.azure.com/ with the Microsoft account you authorized, then connect again."
)

// azureDevOpsInstallState is what the state of an Azure DevOps authorization names: where the
// connection goes, and who started it.
type azureDevOpsInstallState struct {
	orgName string
	adoOrg  string
	userID  uuid.UUID
	nonce   string
}

// mintAzureDevOpsInstallState issues the state an Azure DevOps authorization for orgName, started
// by userID, is completed with. The payload is "orgName|adoOrg|returnPath|userID.nonce". The
// page Microsoft returns to reads the organization and return path out of it, and takes exactly
// these four fields. Returns "" when state signing is not configured.
func mintAzureDevOpsInstallState(orgName, adoOrg, returnPath string, userID uuid.UUID) string {
	payload := strings.Join([]string{orgName, adoOrg, url.QueryEscape(returnPath), userID.String() + "." + uuid.NewString()}, "|")
	return mintOAuthState(stateAzureDevOpsInstall, payload)
}

// readAzureDevOpsInstallState reads a state mintAzureDevOpsInstallState issued and that has not
// expired; ok is false for any other. The Azure DevOps organization is the caller's own text, so
// a payload with any other number of fields is refused rather than read as shifted ones.
func readAzureDevOpsInstallState(state string) (started azureDevOpsInstallState, ok bool) {
	payload, ok := verifyOAuthState(stateAzureDevOpsInstall, state)
	if !ok {
		return azureDevOpsInstallState{}, false
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 4 || parts[0] == "" {
		return azureDevOpsInstallState{}, false
	}
	user, nonce, _ := strings.Cut(parts[3], ".")
	userID, err := uuid.Parse(user)
	if err != nil || nonce == "" {
		return azureDevOpsInstallState{}, false
	}
	return azureDevOpsInstallState{orgName: parts[0], adoOrg: parts[1], userID: userID, nonce: nonce}, true
}

// spendState records the state of a flow as used and reports whether this request is its first.
func (h *VCSAppInstallationHandlerV2) spendState(ctx context.Context, flow, nonce string) (bool, error) {
	if h.usedStates == nil {
		return false, errors.New("no store for used states is configured")
	}
	return h.usedStates.SetNX(ctx, "vcs:"+flow+"-state:"+nonce, 1, oauthStateTTL).Result()
}

// SetOrgResolver sets what CompleteAzureDevOpsInstallation holds a token to its organization with.
func (h *VCSAppInstallationHandlerV2) SetOrgResolver(resolver middleware.OrgResolver) {
	h.orgResolver = resolver
}

// SetUsedStateStore sets where a spent state is recorded, so that it is taken once. Without one,
// connecting GitHub starts at its installation page and nothing is listed, and an Azure DevOps
// connection is not completed.
func (h *VCSAppInstallationHandlerV2) SetUsedStateStore(store *redis.Client) {
	h.usedStates = store
}

// listsInstallations reports whether connecting can start by listing the person's installations.
func (h *VCSAppInstallationHandlerV2) listsInstallations() bool {
	return h.usedStates != nil && h.githubAppManager.UserAuthorizationConfigured()
}

// gitHubInstallURL is GitHub's page for installing the App, which returns state to the Setup URL.
func (h *VCSAppInstallationHandlerV2) gitHubInstallURL(query url.Values) string {
	return fmt.Sprintf("https://github.com/apps/%s/installations/new?%s", h.githubAppManager.GetAppName(), query.Encode())
}

// SetAppURL sets the SPA's public origin (STACKWEAVER_APP_URL). The App's user authorization
// returns to its /vcs/github/authorized page; without an origin GitHub picks the App's first
// registered callback URL.
func (h *VCSAppInstallationHandlerV2) SetAppURL(appURL string) {
	h.appURL = strings.TrimRight(appURL, "/")
}

// gitHubAuthorizeRedirectURI is where GitHub returns a person who authorized the App, or "" to
// leave it to GitHub. The authorization and the code exchange must name the same one.
func (h *VCSAppInstallationHandlerV2) gitHubAuthorizeRedirectURI() string {
	if h.appURL == "" {
		return ""
	}
	return h.appURL + gitHubAuthorizedPath
}

// authorizeConnecting holds a step of connecting orgID to a VCS provider to what the connection takes:
// an admin key if with a key, and the permission to manage VCS settings. It writes the refusal.
func (h *VCSAppInstallationHandlerV2) authorizeConnecting(c *gin.Context, orgID uuid.UUID) bool {
	mayManage := func(ctx context.Context) (bool, error) {
		user, err := h.authService.GetUserFromContext(c)
		if err != nil || h.rbacService == nil {
			return false, err
		}
		return h.rbacService.CheckOrgManageVCSSettings(ctx, user.ID, orgID)
	}
	return middleware.AuthorizeTokenOrgAdmin(c, orgID, mayManage) &&
		authorizeManageVCSSettings(c, h.authService, h.rbacService, orgID, "Organization not found")
}

// AuthorizeInstallation is the second step of connecting a GitHub App installation. GitHub's
// Setup URL redirect brings the browser back with the installation id and the state the start
// issued; this takes that state back and answers with GitHub's page for authorizing the App,
// carrying a new state bound to the organization, the caller and the installation. A person who
// has already authorized the App is sent straight back by GitHub without seeing that page.
//
// The authorization is what lets the completion confirm that the person can access the
// installation at GitHub: the installation id alone says nothing about who installed it.
// GET /api/v2/organizations/:name/vcs-connections/github/installations/:installation_id/authorize
func (h *VCSAppInstallationHandlerV2) AuthorizeInstallation(c *gin.Context) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	// The state issued below is what the completion accepts, so this read issues the means to a
	// change, as the start does.
	if !h.authorizeConnecting(c, org.ID) {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	escapedReturn, ok := readGitHubInstallState(c.Query("state"), org.Name, user.ID)
	if !ok {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubInstallStateRefusal)
		return
	}
	installationID := c.Param("installation_id")
	if !validGitHubInstallationID(installationID) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid GitHub installation id")
		return
	}
	if h.githubAppManager == nil || !h.githubAppManager.UserAuthorizationConfigured() {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", gitHubUserAuthorizationNotConfigured)
		return
	}

	state := mintGitHubAuthorizeState(org.Name, escapedReturn, user.ID, installationID)
	if state == "" {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "OAuth state signing is not configured (ENCRYPTION_KEY unset)")
		return
	}
	authURL := h.githubAppManager.UserAuthorizationURL(state, h.gitHubAuthorizeRedirectURI())
	jsonapi.WriteMeta(c, http.StatusOK, VCSAuthURLMeta{AuthURL: authURL})
}

// gitHubUserAuthorizationNotConfigured answers a GitHub App connection on a deployment without
// the App's OAuth client credentials, which confirming the installation takes.
const gitHubUserAuthorizationNotConfigured = "GitHub App user authorization is not configured. Set GITHUB_APP_CLIENT_ID and GITHUB_APP_CLIENT_SECRET from the GitHub App's settings, and register <app URL>/vcs/github/authorized as a callback URL of the app."

// InitiateInstallation initiates the GitHub App installation flow
// Returns the installation URL for the frontend to redirect to
// GET /api/v2/organizations/:name/vcs-connections/github/install
func (h *VCSAppInstallationHandlerV2) InitiateInstallation(c *gin.Context) {
	orgName := c.Param("name")
	redirect := c.Query("redirect")
	returnPath := c.Query("return")

	// Verify organization exists
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// Starting an installation is the first half of connecting the organization, so it takes
	// what connecting takes. The state issued below is what CreateConnectionFromInstallation
	// accepts, so this read issues the means to a change: a token needs admin scope here, not
	// only the read scope the wall asks of a GET.
	if !h.authorizeConnecting(c, org.ID) {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	if h.githubAppManager == nil || !h.githubAppManager.IsEnabled() {
		jsonapi.WriteError(c, http.StatusInternalServerError, "GitHub App Not Configured", "The GitHub App integration is not available. Check the API pod logs for initialization errors (search for 'GitHub App Manager'). Common causes: missing GITHUB_APP_ID/GITHUB_APP_NAME env vars, or the PEM private key lost its newlines during secret provisioning.")
		return
	}

	// A person may connect an installation that exists already, which GitHub's installation page
	// gives no way back from. So GitHub is asked first who they are, and the listing step offers
	// what they administer. The meta keeps its name: it is where the start sends the browser.
	if h.listsInstallations() {
		state := mintGitHubChooseState(org.Name, returnPath, user.ID)
		if state == "" {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "OAuth state signing is not configured (ENCRYPTION_KEY unset)")
			return
		}
		jsonapi.WriteMeta(c, http.StatusOK, VCSInstallURLMeta{InstallURL: h.githubAppManager.UserAuthorizationURL(state, h.gitHubAuthorizeRedirectURI())})
		return
	}

	// GitHub returns the state unchanged on the redirect to the app's Setup URL, together with
	// the installation id. The installation id says nothing about who started the installation,
	// so the state is what ties the completion to this start: signed, expiring, and naming both
	// the organization and the caller, who must be the one to complete it.
	state := mintGitHubInstallState(org.Name, returnPath, user.ID)
	if state == "" {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "OAuth state signing is not configured (ENCRYPTION_KEY unset)")
		return
	}

	// GitHub App installation URL
	// Users will be redirected here to install the app on their organization
	query := url.Values{"state": {state}}
	// If a redirect URL is provided, include it so GitHub sends users back to our app
	if redirect != "" {
		query.Set("redirect_url", redirect)
	}
	// Return the installation URL as JSON (frontend will handle redirect)
	jsonapi.WriteMeta(c, http.StatusOK, VCSInstallURLMeta{InstallURL: h.gitHubInstallURL(query)})
}

// GitHubAvailableInstallationsMeta accompanies the listing of the installations a person can
// connect: the install state the authorize step takes for any of them, GitHub's page for
// installing the App on another account with that state, and how many installations GitHub would
// not say the person's standing for. Those are counted and never named.
type GitHubAvailableInstallationsMeta struct {
	State      string `json:"state"`
	InstallURL string `json:"install-url"`
	Unchecked  int    `json:"unchecked-count"`
}

// ListAvailableInstallations lists the installations of the GitHub App that the signed-in person
// administers, as GitHub says it of them: never from this deployment's connections. It takes the
// state the start issued (query `state`, once) and the code GitHub returned with it, in a
// vcs-connections document. It connects nothing: connecting one goes on at AuthorizeInstallation.
// POST /api/v2/organizations/:name/vcs-connections/github/available-installations
func (h *VCSAppInstallationHandlerV2) ListAvailableInstallations(c *gin.Context) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	if !h.authorizeConnecting(c, org.ID) {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	escapedReturn, nonce, ok := readGitHubChooseState(c.Query("state"), org.Name, user.ID)
	if !ok {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubInstallStateRefusal)
		return
	}
	if h.githubAppManager == nil || !h.githubAppManager.IsEnabled() || !h.listsInstallations() {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", gitHubUserAuthorizationNotConfigured)
		return
	}
	var req InstallationCompletionRequest
	if !jsonapi.BindDocument(c, &req, vcsConnectionsType) {
		return
	}
	ctx := c.Request.Context()
	first, err := h.spendState(ctx, "github-choose", nonce)
	if err != nil {
		logger.Errorf("Recording a GitHub connection state as used: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "The GitHub connection could not be continued. Try again.")
		return
	}
	if !first {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubInstallStateRefusal)
		return
	}

	administered, unchecked, err := h.githubAppManager.ListAdministeredInstallations(ctx, req.Data.Attributes.Code, h.gitHubAuthorizeRedirectURI())
	switch {
	case err == nil:
	case errors.Is(err, vcs.ErrUserAuthorizationNotGranted):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubAuthorizationRefusal)
		return
	default:
		logger.Warnf("Listing the GitHub installations for organization %s: %v", org.Name, err)
		jsonapi.WriteError(c, http.StatusBadGateway, "Bad Gateway", "GitHub could not be asked which installations you administer. Try again.")
		return
	}

	state := mintGitHubInstallStateFor(org.Name, escapedReturn, user.ID)
	if state == "" {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "OAuth state signing is not configured (ENCRYPTION_KEY unset)")
		return
	}
	resources := make([]jsonapi.Resource[GitHubAppInstallationAttributes], 0, len(administered))
	for _, installation := range administered {
		resources = append(resources, installationResource(installationRow{
			InstallationID: strconv.FormatInt(installation.ID, 10),
			AccountName:    installation.AccountLogin,
			AccountType:    installation.AccountType,
		}))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, resources, GitHubAvailableInstallationsMeta{
		State:      state,
		InstallURL: h.gitHubInstallURL(url.Values{"state": {state}}),
		Unchecked:  unchecked,
	})
}

// InitiateAzureDevOpsInstallation initiates the Azure DevOps OAuth2 installation flow
// Returns the authorization URL for the frontend to redirect to
// GET /api/v2/organizations/:name/vcs-connections/azure-devops/install
func (h *VCSAppInstallationHandlerV2) InitiateAzureDevOpsInstallation(c *gin.Context) {
	orgName := c.Param("name")
	adoOrg := c.Query("ado_org")    // Azure DevOps organization name
	returnPath := c.Query("return") // Where to send user after auth

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// The state issued below is what CompleteAzureDevOpsInstallation accepts from this caller, so
	// this read issues the means to a change: a token needs admin scope here, not only the read
	// scope the wall asks of a GET.
	if !h.authorizeConnecting(c, org.ID) {
		return
	}

	if h.azureDevOpsManager == nil || !h.azureDevOpsManager.IsEnabled() {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "Azure DevOps OAuth is not configured. Please set AZURE_DEVOPS_CLIENT_ID, AZURE_DEVOPS_CLIENT_SECRET, and AZURE_DEVOPS_REDIRECT_URI.")
		return
	}

	// The name is checked here, before Microsoft asks the person to authorize anything.
	if !vcs.ValidAzureDevOpsOrganization(adoOrg) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "ado_org must be the name of an Azure DevOps organization, as in https://dev.azure.com/<name>: at most 50 letters, digits and hyphens, starting and ending with a letter or digit")
		return
	}

	// The state ties the completion to this start: signed, expiring (AUD-155), and naming both
	// the organization and the caller, who must be the one to complete it.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	state := mintAzureDevOpsInstallState(org.Name, adoOrg, returnPath, user.ID)
	if state == "" {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "OAuth state signing is not configured (ENCRYPTION_KEY unset)")
		return
	}

	authURL := h.azureDevOpsManager.GetAuthorizationURL(state)
	jsonapi.WriteMeta(c, http.StatusOK, VCSAuthURLMeta{AuthURL: authURL})
}

// CreateConnectionFromInstallation is the last step of connecting a GitHub App installation. It
// takes the state AuthorizeInstallation issued (query `state`) and the code GitHub returned with
// it (a vcs-connections document carrying the code attribute), confirms that the person who
// authorized the App administers the account the installation is on, and creates the
// organization's GitHub connection or updates the one it has for that installation.
// POST /api/v2/organizations/:name/vcs-connections/github/installations/:installation_id
func (h *VCSAppInstallationHandlerV2) CreateConnectionFromInstallation(c *gin.Context) {
	orgName := c.Param("name")
	installationID := c.Param("installation_id")

	// Get organization
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// This creates the organization's GitHub connection or points the existing one at another
	// installation, so it takes the permission that creating and deleting a connection take.
	// Checked before the installation is looked up at GitHub and before anything is written.
	if !authorizeManageVCSSettings(c, h.authService, h.rbacService, org.ID, "Organization not found") {
		return
	}

	// The installation id arrives through the browser and says nothing about who installed it,
	// so it is accepted only together with the state AuthorizeInstallation issued (for this
	// organization, this caller and this installation, not yet expired) and the code GitHub
	// returned with it. Checked before anything is asked of GitHub or written.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if !verifyGitHubAuthorizeState(c.Query("state"), org.Name, user.ID, installationID) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubInstallStateRefusal)
		return
	}

	if h.githubAppManager == nil || !h.githubAppManager.IsEnabled() {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "GitHub App is not configured.")
		return
	}

	// The code GitHub returned with the state travels in the body, which access logs do not
	// record, as a vcs-connections document. An empty code is refused below by GitHub's answer.
	var req InstallationCompletionRequest
	if !jsonapi.BindDocument(c, &req, vcsConnectionsType) {
		return
	}
	body := req.Data.Attributes

	// The connection reads every repository the installation covers, so the person who authorized
	// the App must administer the account it is on. The user access token this takes is used for
	// that one check inside the call and then revoked.
	ctx := c.Request.Context()
	switch err := h.githubAppManager.VerifyUserAdministersInstallation(ctx, body.Code, h.gitHubAuthorizeRedirectURI(), installationID); {
	case err == nil:
	case errors.Is(err, vcs.ErrUserAuthorizationNotConfigured):
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", gitHubUserAuthorizationNotConfigured)
		return
	case errors.Is(err, vcs.ErrUserAuthorizationNotGranted):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubAuthorizationRefusal)
		return
	case errors.Is(err, vcs.ErrInstallationNotAccessible):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubInstallationAccessRefusal)
		return
	case errors.Is(err, vcs.ErrInstallationNotAdministered):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubInstallationAdminRefusal)
		return
	case errors.Is(err, vcs.ErrMembershipNotReadable):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", gitHubMembershipNotReadable)
		return
	default:
		logger.Warnf("Confirming administration of GitHub installation %s for organization %s: %v", installationID, org.Name, err)
		jsonapi.WriteError(c, http.StatusBadGateway, "Bad Gateway", "GitHub could not be asked whether you administer this installation's account. Try again.")
		return
	}

	// Get installation info from GitHub
	githubService := h.githubAppManager.GetService()
	installation, err := githubService.GetInstallation(ctx, installationID)
	if err != nil {
		if errors.Is(err, vcs.ErrInstallationNotFound) {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "The GitHub App has no such installation. Connect GitHub again from the organization's VCS settings.")
			return
		}
		logger.Warnf("Reading GitHub installation %s for organization %s: %v", installationID, org.Name, err)
		jsonapi.WriteError(c, http.StatusBadGateway, "Bad Gateway", "GitHub could not be asked about this installation. Try again.")
		return
	}
	reply := func(connection *models.VCSConnection, status int) {
		outcome := connection.LastReattach
		pending := connection.ReattachPendingAt != nil
		if pending {
			attachCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			attachCtx = coreaudit.ContextWithMeta(attachCtx, audit.RequestMeta(c))
			providers := h.vcsRegistry
			if providers == nil {
				providers = vcs.NewProviderRegistry(h.githubAppManager, nil, nil, nil)
			}
			var err error
			outcome, err = vcsidentity.FinishReattach(attachCtx, h.vcsConnectionRepo.DB(), providers, *connection)
			if err != nil {
				logger.Warnf("Reattaching repositories for VCS connection %s: %v", connection.ID, err)
			} else {
				pending = false
			}
		}
		jsonapi.WriteDocument(c, status, jsonapi.Resource[VCSConnectionAckWithTypeAttributes]{
			ID:   connection.ID.String(),
			Type: "vcs-connections",
			Attributes: VCSConnectionAckWithTypeAttributes{
				Provider:        connection.Provider,
				AccountName:     connection.AccountName,
				AccountType:     connection.AccountType,
				ReattachPending: pending,
				LastReattach:    outcome,
			},
		})
	}

	// The installation is the connection's identity (#938): completing it again updates that
	// connection, and any other installation adds one beside it.
	verifiedAccount := installation.ID == installationID && installation.AccountID != ""
	update := func(existing *models.VCSConnection) {
		existing.AccountName = installation.AccountName
		existing.AccountType = installation.AccountType
		existing.AccountID = nil
		if verifiedAccount {
			existing.AccountID = &installation.AccountID
		}
		if err := h.vcsConnectionRepo.UpdateAccount(existing); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update VCS connection")
			return
		}
		// The account update changed the observed connection revision.
		saved, err := h.vcsConnectionRepo.GetByOrganizationAndInstallation(org.ID, installationID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "VCS connection could not be read.")
			return
		}
		reply(saved, http.StatusOK)
	}
	existing, getErr := h.vcsConnectionRepo.GetByOrganizationAndInstallation(org.ID, installationID)
	// Only "not found" means there is none. Any other error leaves the question unanswered, and
	// creating on it would be refused by the identity index anyway.
	if getErr != nil && !errors.Is(getErr, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check for an existing VCS connection")
		return
	}
	if getErr == nil {
		update(existing)
		return
	}

	connection := &models.VCSConnection{
		OrganizationID: org.ID,
		Provider:       models.VCSProviderGitHub,
		InstallationID: installationID,
		AccountName:    installation.AccountName,
		AccountType:    installation.AccountType,
	}
	if verifiedAccount {
		connection.AccountID = &installation.AccountID
		connection.ReattachPendingAt = new(time.Now())
	}
	if err := h.vcsConnectionRepo.Create(connection); err != nil {
		// A concurrent completion of the same installation created it first; this one updates it.
		if repository.IsUniqueViolation(err) {
			if winner, err := h.vcsConnectionRepo.GetByOrganizationAndInstallation(org.ID, installationID); err == nil {
				update(winner)
				return
			}
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create VCS connection")
		return
	}

	reply(connection, http.StatusCreated)
}

// InstallationCompletionRequest is the document that completes a GitHub App installation or an
// Azure DevOps authorization: the code the provider returned when the person authorized
// Stackweaver, as an attribute of the vcs-connections resource the step creates or updates
// (#858, D6). It travels in the body, which access logs do not record; the state stays in the
// query.
type InstallationCompletionRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			Code string `json:"code"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *InstallationCompletionRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}
