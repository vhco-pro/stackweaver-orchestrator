// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/ansible/jobnames"
	"github.com/michielvha/stackweaver/core/services/oidc"
	"github.com/michielvha/stackweaver/core/settings"
)

// workload is what the identity of one job needs from its engine (#933, D2, D8, AC37).
type workload struct {
	// kind names it in a refusal: run or job.
	kind string
	// sessionID is the run or job in the AWS session name.
	sessionID string
	// mint signs a token for an audience with the job's claims.
	mint func(audience string) (string, error)
	// bound is the cloud the attempt's recorded identity binding covers. The platform's identity for
	// that cloud is left out: its variables would replace the ones the binding's pod is given.
	bound string
	// azure writes the variables the engine's Azure tooling reads; nil leaves Azure out.
	azure func(env map[string]string, cfg *models.AzureOIDCConfiguration, token string)
}

// guardedBindingRefusal refuses an apply under mutation protection whose attempt runs with an
// identity binding. The protected engine does not run with the pod's identity, so the apply would
// act with other credentials than the binding its owner selected.
func guardedBindingRefusal(run *models.Run) error {
	if boundCloud(run.Placement, run.Attempt) == "" {
		return nil
	}
	return fmt.Errorf("identity binding %q cannot be used for an apply under mutation protection; select no binding for the workspace and use the organization's OIDC configuration", run.Placement.Identity.Name)
}

// callerTokenExpiry is when the API key of the request expires, or nil.
func callerTokenExpiry(c *gin.Context) *time.Time {
	raw, _ := c.Get("api_key")
	if key, ok := raw.(*models.APIKey); ok && key != nil {
		return key.ExpiresAt
	}
	return nil
}

// refuseJobArtifacts tells the executor to fail the job with err's sentence.
func refuseJobArtifacts(c *gin.Context, jobID string, err error) {
	logger.Warnf("Job %s is not handed to its runner: %v", jobID, err)
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
}

// The clouds a job can hold an identity for.
const (
	cloudAzure = jobnames.CloudAzure
	cloudAWS   = jobnames.CloudAWS
	cloudGCP   = jobnames.CloudGCP
	cloudVault = jobnames.CloudVault
)

// boundCloud is the cloud of the identity binding the attempt was admitted with, or "" when it runs
// with the platform identity or no decision was recorded for it.
func boundCloud(p models.JobPlacement, attempt int) string {
	if p.Identity == nil || p.Identity.BindingID == nil || p.IdentityAttempt != max(attempt, 1) {
		return ""
	}
	switch p.Identity.Mechanism {
	case models.IdentityMechanismAWSIRSA, models.IdentityMechanismAWSPodIdentity:
		return cloudAWS
	case models.IdentityMechanismAzureWorkloadIdentity:
		return cloudAzure
	case models.IdentityMechanismGCPWorkloadIdentity:
		return cloudGCP
	}
	return ""
}

// ownAzureCredentialOf names the job's own Azure credential the attempt was admitted with in place of an
// Azure binding, or is empty.
func ownAzureCredentialOf(p models.JobPlacement, attempt int) string {
	if p.Identity == nil || p.IdentityAttempt != max(attempt, 1) {
		return ""
	}
	return p.Identity.AzureCredential
}

// withSubscription is env with name set to subscription, unless subscription is empty or env already
// holds one of own, the variables an Azure identity of the job's own sets: an identity and its
// subscription always come from the same place.
func withSubscription(env map[string]string, name, subscription string, own ...string) map[string]string {
	if subscription == "" || slices.ContainsFunc(own, func(n string) bool { return env[n] != "" }) {
		return env
	}
	if env == nil {
		env = map[string]string{}
	}
	env[name] = subscription
	return env
}

// ownCredentials reports whether env, the job's own variables, already says how the job
// authenticates to cloud. Adding the organization's identity beside such a credential would replace
// it or make the provider choose between the two.
func ownCredentials(cloud string, env map[string]string) bool {
	set := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return env[name] != "" })
	}
	is := func(name string, want bool) bool {
		v, err := strconv.ParseBool(env[name])
		return err == nil && v == want
	}
	switch cloud {
	case cloudAzure:
		return set("ARM_CLIENT_SECRET", "ARM_CLIENT_SECRET_FILE_PATH", "ARM_CLIENT_CERTIFICATE", "ARM_CLIENT_CERTIFICATE_PATH",
			"ARM_OIDC_TOKEN", "ARM_OIDC_TOKEN_FILE_PATH", "ARM_OIDC_REQUEST_TOKEN") ||
			is("ARM_USE_MSI", true) || is("ARM_USE_AKS_WORKLOAD_IDENTITY", true) || is("ARM_USE_OIDC", false)
	case cloudAWS:
		return set("AWS_WEB_IDENTITY_TOKEN_FILE")
	case cloudGCP:
		return set("GOOGLE_CREDENTIALS", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_OAUTH_ACCESS_TOKEN",
			"GOOGLE_CLOUD_KEYFILE_JSON", "GCLOUD_KEYFILE_JSON")
	case cloudVault:
		return set("VAULT_TOKEN")
	}
	return false
}

// ownAzureIdentity reports whether env, the variables of an OpenTofu run on an Azure binding, makes the
// azurerm provider use another identity than the binding's. ARM_USE_AKS_WORKLOAD_IDENTITY selects the
// pod's identity, which is the binding's, and the provider then prefers it to a managed identity;
// a client secret, a certificate or a token of the run's own still comes first.
func ownAzureIdentity(env map[string]string) bool {
	const asPod = "ARM_USE_AKS_WORKLOAD_IDENTITY"
	if v, err := strconv.ParseBool(env[asPod]); err == nil && v {
		env = maps.Clone(env)
		for _, name := range []string{asPod, "ARM_USE_MSI", "ARM_USE_OIDC"} {
			delete(env, name)
		}
	}
	return ownCredentials(cloudAzure, env)
}

// setDefaults adds the variables of defaults that env does not set, so a variable the job's owner
// chose wins over the organization's registration.
func setDefaults(env, defaults map[string]string) {
	for name, value := range defaults {
		if env[name] == "" {
			env[name] = value
		}
	}
}

// workloadIdentityEnv adds to env the platform-minted per-run identity of each provider the
// organization configured, under the same variables on both engines; the executor materializes
// them. A cloud the attempt's identity binding covers, or that env already carries credentials for,
// is left out, and a variable env sets keeps its value. It fails when a configured identity cannot be read or minted, so no job runs without one.
func (h *RunnerAgentHandler) workloadIdentityEnv(orgID uuid.UUID, w workload, env map[string]string) (map[string]string, error) {
	if h.oidcTokenService == nil {
		return env, nil
	}
	if env == nil {
		env = map[string]string{}
	}
	unreadable := func(provider string, err error) error {
		logger.Errorf("Reading the %s OIDC configuration of organization %s: %v", provider, orgID, err)
		return fmt.Errorf("the %s's %s per-run identity could not be read", w.kind, provider)
	}
	token := func(provider, audience string) (string, error) {
		t, err := w.mint(audience)
		if err != nil {
			return "", fmt.Errorf("the %s's %s per-run identity could not be minted: %w", w.kind, provider, err)
		}
		return t, nil
	}

	// Decided from the job's own variables, before any provider below adds to them.
	own := map[string]bool{}
	for _, cloud := range []string{cloudAzure, cloudAWS, cloudGCP, cloudVault} {
		own[cloud] = w.bound == cloud || ownCredentials(cloud, env)
	}

	if h.azureOIDCRepo != nil && w.azure != nil && !own[cloudAzure] {
		configs, err := h.azureOIDCRepo.GetByOrganization(orgID)
		if err != nil {
			return nil, unreadable("Azure", err)
		}
		if len(configs) > 0 {
			t, err := token("Azure", "api://AzureADTokenExchange")
			if err != nil {
				return nil, err
			}
			w.azure(env, &configs[0], t)
		}
	}
	if h.awsOIDCRepo != nil && !own[cloudAWS] {
		configs, err := h.awsOIDCRepo.GetByOrganization(orgID)
		if err != nil {
			return nil, unreadable("AWS", err)
		}
		if len(configs) > 0 {
			t, err := token("AWS", "sts.amazonaws.com")
			if err != nil {
				return nil, err
			}
			setDefaults(env, map[string]string{
				"AWS_ROLE_ARN":          configs[0].RoleARN,
				"AWS_ROLE_SESSION_NAME": "stackweaver-" + w.sessionID,
			})
			// The executor writes it to a file and sets AWS_WEB_IDENTITY_TOKEN_FILE.
			env["AWS_WEB_IDENTITY_TOKEN"] = t
		}
	}
	if h.gcpOIDCRepo != nil && !own[cloudGCP] {
		configs, err := h.gcpOIDCRepo.GetByOrganization(orgID)
		if err != nil {
			return nil, unreadable("GCP", err)
		}
		if len(configs) > 0 {
			cfg := configs[0]
			// Workload Identity Federation's audience is the provider's full resource name.
			t, err := token("GCP", "//iam.googleapis.com/"+cfg.WorkloadProviderName)
			if err != nil {
				return nil, err
			}
			// The executor writes the token and credential configuration files.
			env["GCP_OIDC_RAW_TOKEN"] = t
			env["GCP_OIDC_SERVICE_ACCOUNT_EMAIL"] = cfg.ServiceAccountEmail
			env["GCP_OIDC_WORKLOAD_PROVIDER_NAME"] = cfg.WorkloadProviderName
			env["GCP_OIDC_PROJECT_NUMBER"] = cfg.ProjectNumber
		}
	}
	if h.vaultOIDCRepo != nil && !own[cloudVault] {
		configs, err := h.vaultOIDCRepo.GetByOrganization(orgID)
		if err != nil {
			return nil, unreadable("Vault", err)
		}
		// A job pointed at another Vault or namespace authenticates there itself: a token of this
		// registration does not belong beside that address or namespace.
		if len(configs) > 0 && sameVault(env, &configs[0]) {
			cfg := configs[0]
			t, err := token("Vault", oidc.VaultWorkloadIdentityAudience)
			if err != nil {
				return nil, err
			}
			// Only the job's machine can reach the customer's Vault: the executor runs the login.
			env["VAULT_OIDC_RAW_TOKEN"] = t
			env["VAULT_OIDC_ADDRESS"] = cfg.Address
			env["VAULT_OIDC_ROLE"] = cfg.RoleName
			env["VAULT_OIDC_NAMESPACE"] = cfg.Namespace
			env["VAULT_OIDC_AUTH_PATH"] = cfg.JWTAuthPath
			env["VAULT_OIDC_ENCODED_CACERT"] = cfg.TLSCACertificate
		}
	}
	return env, nil
}

// sameVault reports whether the job's own VAULT_ADDR and VAULT_NAMESPACE, where it sets them, name the
// registered Vault and namespace.
func sameVault(env map[string]string, cfg *models.VaultOIDCConfiguration) bool {
	same := func(own, registered string) bool {
		return own == "" || strings.Trim(own, "/") == strings.Trim(registered, "/")
	}
	return same(env["VAULT_ADDR"], cfg.Address) && same(env["VAULT_NAMESPACE"], cfg.Namespace)
}

// tofuWorkloadIdentityEnv is an OpenTofu run's identity. The run's workspace, project and
// organization are loaded.
//
// tokenExpires is when the job token the caller holds expires, or nil. It was set from the timeout
// the launcher enforces, so an edit of the timeout since then does not shorten the identity.
func (h *RunnerAgentHandler) tofuWorkloadIdentityEnv(run *models.Run, env map[string]string, tokenExpires *time.Time) (map[string]string, []repository.JobSecretEntry, error) {
	project := &run.Workspace.Project
	phase := recordPhase(run)
	timeout := settings.EffectiveWorkspaceRunTimeout(&run.Workspace, settings.RunTimeoutLimits(os.Getenv)).Value
	jobTimeout := time.Duration(timeout) * time.Second
	if tokenExpires != nil {
		jobTimeout = max(jobTimeout, time.Until(*tokenExpires)-apikey.JobTokenGrace)
	}
	var entries []repository.JobSecretEntry
	environment, err := h.workloadIdentityEnv(project.OrganizationID, workload{
		kind:      "run",
		sessionID: run.ID,
		bound:     boundCloud(run.Placement, run.Attempt),
		mint: func(audience string) (string, error) {
			token, err := h.oidcTokenService.GenerateToken(oidc.TokenRequest{
				Audience:         audience,
				OrganizationName: project.Organization.Name,
				OrganizationID:   project.OrganizationID.String(),
				ProjectName:      project.Name,
				ProjectID:        project.ID.String(),
				WorkspaceName:    run.Workspace.Name,
				WorkspaceID:      run.WorkspaceID,
				RunID:            run.ID,
				RunPhase:         phase,
				JobTimeout:       jobTimeout,
			})
			if err == nil {
				entries = append(entries, repository.JobSecretEntry{Name: audience, Value: token, Class: repository.JobSecret})
			}
			return token, err
		},
		azure: func(env map[string]string, cfg *models.AzureOIDCConfiguration, token string) {
			setDefaults(env, map[string]string{
				"TFC_WORKLOAD_IDENTITY_TOKEN": token,
				"ARM_OIDC_TOKEN":              token,
				"ARM_SUBSCRIPTION_ID":         cfg.SubscriptionID,
				"ARM_TENANT_ID":               cfg.TenantID,
				"ARM_USE_OIDC":                "true",
			})
			if env["ARM_CLIENT_ID"] == "" && env["ARM_CLIENT_ID_FILE_PATH"] == "" {
				env["ARM_CLIENT_ID"] = cfg.ClientID
			}
		},
	}, env)
	if err != nil {
		return nil, nil, err
	}
	return environment, entries, nil
}

// ansibleWorkloadIdentityEnv is an Ansible job's identity, the same four an OpenTofu run's artifacts
// carry. An attached Azure credential wins over the organization's Azure identity. minted reports
// whether env carries a token, which refuseChangedTemplate needs to know at the final authorization.
func (h *RunnerAgentHandler) ansibleWorkloadIdentityEnv(job *models.AnsibleJob, env map[string]string) (_ map[string]string, minted bool, _ error) {
	if h.oidcTokenService == nil {
		return env, false, nil
	}
	var project models.Project
	if err := h.db.Preload("Organization").First(&project, "id = ?", job.ProjectID).Error; err != nil {
		logger.Errorf("Reading the project of Ansible job %s: %v", job.ID, err)
		return nil, false, errors.New("the job's project could not be read for its per-run identity")
	}
	timeout := settings.JobTimeLimit(job, settings.RunTimeoutLimits(os.Getenv)).Value
	// Read once, and only when a provider needs a token: a rename in between would give the job's
	// tokens different subjects.
	subjectName := sync.OnceValues(func() (string, error) { return h.ansibleJobIdentityName(job) })
	w := workload{
		kind:      "job",
		sessionID: job.ID.String(),
		bound:     boundCloud(job.Placement, job.Attempt),
		mint: func(audience string) (string, error) {
			name, err := subjectName()
			if err != nil {
				return "", err
			}
			minted = true
			return h.oidcTokenService.GenerateWorkloadToken(oidc.WorkloadTokenRequest{
				Audience:         audience,
				OrganizationName: project.Organization.Name,
				OrganizationID:   project.OrganizationID.String(),
				ProjectName:      project.Name,
				ProjectID:        project.ID.String(),
				ResourceType:     ansible.JobIdentityType(job),
				ResourceName:     name,
				ActionKind:       oidc.ActionRun,
				ActionID:         job.ID.String(),
				JobTimeout:       time.Duration(timeout) * time.Second,
			})
		},
	}
	if env["AZURE_CLIENT_ID"] == "" {
		w.azure = func(env map[string]string, cfg *models.AzureOIDCConfiguration, token string) {
			env["AZURE_CLIENT_ID"] = cfg.ClientID
			env["AZURE_TENANT_ID"] = cfg.TenantID
			// azure.azcollection reads the legacy AZURE_TENANT name.
			env["AZURE_TENANT"] = cfg.TenantID
			env["AZURE_SUBSCRIPTION_ID"] = cfg.SubscriptionID
			env["AZURE_FEDERATED_TOKEN"] = token
			env["ARM_OIDC_TOKEN"] = token
			env["ARM_CLIENT_ID"] = cfg.ClientID
			env["ARM_SUBSCRIPTION_ID"] = cfg.SubscriptionID
			env["ARM_TENANT_ID"] = cfg.TenantID
			env["ARM_USE_OIDC"] = "true"
		}
	}
	env, err := h.workloadIdentityEnv(project.OrganizationID, w, env)
	return env, minted, err
}

// azureJobIdentity says, for the job's log, which identity an Ansible job with the variables env signs in
// to Azure as, or "" when it has none. It names the identity and never holds a secret.
func azureJobIdentity(job *models.AnsibleJob, credentials []models.AnsibleCredential, env map[string]string) string {
	binding := ""
	if boundCloud(job.Placement, job.Attempt) == cloudAzure {
		binding = fmt.Sprintf("identity binding %q", job.Placement.Identity.Name)
	}
credentialLoop:
	for i := range slices.Backward(credentials) {
		credential := &credentials[i]
		switch {
		case setsVariable(credentials[i:i+1], "AZURE_CLIENT_ID"), credential.SignsInToAzure():
			return fmt.Sprintf("credential %q", credential.Name)
		case credential.Type != models.CredentialTypeAzure:
			continue
		case credential.AzureClientID != "" && binding != "":
			return fmt.Sprintf("the client of credential %q with the token of %s", credential.Name, binding)
		case credential.AzureClientID != "":
			return fmt.Sprintf("credential %q, which has no client secret", credential.Name)
		}
		break credentialLoop // the job is handed its last Azure credential and no other
	}
	switch {
	case binding != "":
		return binding
	case env["AZURE_FEDERATED_TOKEN"] != "":
		return "the organization's Azure configuration"
	}
	return ""
}

// refuseChangedTemplate refuses a prepared identity whose subject no longer follows from what the job
// stores (#1438, D6): deleting the job's template cleared the reference the subject was decided from.
// current is the job row, locked by the final authorization, so a deletion after it comes after the
// handout. It answers with the identity refusal and returns true when the reference changed.
func refuseChangedTemplate(c *gin.Context, prepared, current *models.AnsibleJob) bool {
	was, is := prepared.TemplateID, current.TemplateID
	if was == is || (was != nil && is != nil && *was == *is) {
		return false
	}
	refuseJobArtifacts(c, current.ID.String(), errors.New("the job's per-run identity could not be provided: its job template was deleted while the identity was prepared"))
	return true
}

// ansibleJobIdentityName is the name in the job's subject, reading its template's when it has one.
func (h *RunnerAgentHandler) ansibleJobIdentityName(job *models.AnsibleJob) (string, error) {
	if job.TemplateID == nil {
		return ansible.JobIdentityName(job, ""), nil
	}
	var template models.AnsibleJobTemplate
	if err := h.db.Select("name").First(&template, "id = ?", *job.TemplateID).Error; err != nil {
		return "", fmt.Errorf("reading the job's template: %w", err)
	}
	return ansible.JobIdentityName(job, template.Name), nil
}
