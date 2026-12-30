// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// attemptIdentity is the identity a job token for this attempt carries (#1113, D3, owner decision
// Q10). It runs in the token's transaction, after the claim checks, with the job row locked:
//   - an attempt that holds a decision replays it unchanged, never re-resolving or refusing on
//     identity grounds, as a launcher recovering its claim needs;
//   - an attempt with no decision that already holds a job token started before decisions were
//     recorded: it gets no identity, no check and no recorded decision;
//   - otherwise this is the first token: it resolves the binding, which refuses one the pool does
//     not offer, leaves out an Azure binding when the job signs in to Azure with a credential of its
//     own, and records the decision with the attempt, the run image the attempt was given
//     (nil for the platform image, #1276 D1) and the image collections of an Ansible job's project
//     (#1600, D2), so all commit with the token or not at all.
func (h *RunnerAgentHandler) attemptIdentity(runner *models.Runner, kind models.JobType, jobID string, pool *uuid.UUID, attempt int, placement models.JobPlacement, target any, image *runnercontract.JobImage) (*runnercontract.Identity, error) {
	if placement.IdentityAttempt == attempt && placement.Identity != nil {
		return tokenIdentity(placement.Identity), nil
	}
	preFeature, err := h.apiKeyService.HasJobToken(kind, jobID, attempt)
	if err != nil {
		return nil, fmt.Errorf("checking for an earlier job token: %w", err)
	}
	if preFeature {
		return nil, nil //nolint:nilnil // a pre-feature attempt keeps the identity it was placed with
	}
	b, scope, err := h.jobBinding(kind, jobID, pool)
	if err != nil {
		return nil, err
	}
	azureCredential := ""
	if b != nil && b.Mechanism == models.IdentityMechanismAzureWorkloadIdentity {
		if azureCredential, err = h.ownAzureCredential(kind, jobID); err != nil {
			return nil, err
		}
		if azureCredential != "" {
			b = nil
		}
	}
	if b != nil {
		if err := identityApplicable(runner, b); err != nil {
			return nil, err
		}
	}
	decision := &models.PlacementIdentity{Mechanism: models.PlacementMechanismPlatform}
	var bindingID *uuid.UUID
	if b != nil {
		decision, bindingID = bindingSnapshot(b), &b.ID
	}
	decision.Scope, decision.AzureCredential = scope, azureCredential
	if placement.Identity != nil {
		decision.ImagePull = placement.Identity.ImagePull
	}
	// An image the platform chose for a preparation is no run image of the organization.
	if image != nil && image.ID != "" {
		id, err := uuid.Parse(image.ID)
		if err != nil {
			return nil, fmt.Errorf("parsing the run image %q of %s: %w", image.ID, jobID, err)
		}
		decision.RunImageID = &id
	}
	if decision.ImageCollections, err = h.projectImageCollections(kind, jobID); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(decision)
	if err != nil {
		return nil, fmt.Errorf("encoding the identity decision: %w", err)
	}
	if err := h.db.Model(target).Updates(map[string]any{
		"placement_identity_attempt":    attempt,
		"placement_identity":            gorm.Expr("?::jsonb", string(raw)),
		"placement_identity_binding_id": bindingID,
	}).Error; err != nil {
		return nil, fmt.Errorf("recording the identity decision of %s: %w", jobID, err)
	}
	return tokenIdentity(decision), nil
}

// ownAzureCredential is the name of the Azure credential with a client secret that an Ansible job or a
// cloud source sync signs in with, or "" when it has none. Its pod then gets no Azure binding: the binding's
// token would be used in place of the credential's secret. The other kinds of work take no such credential
// here: a file sync with one resolves no binding at all.
func (h *RunnerAgentHandler) ownAzureCredential(kind models.JobType, jobID string) (string, error) {
	switch kind { //nolint:exhaustive // an OpenTofu run has no credential of this kind
	case models.JobTypeAnsibleJob:
		id, err := uuid.Parse(jobID)
		if err != nil {
			return "", fmt.Errorf("parsing the job ID %q: %w", jobID, err)
		}
		credentials, err := repository.NewAnsibleJobRepository(h.db).ListUsableCredentials(id)
		if err != nil {
			return "", fmt.Errorf("reading the credentials of job %s: %w", jobID, err)
		}
		// The last Azure credential is the one the job is handed.
		for i := range slices.Backward(credentials) {
			if credentials[i].Type != models.CredentialTypeAzure {
				continue
			}
			if credentials[i].SignsInToAzure() {
				return credentials[i].Name, nil
			}
			return "", nil
		}
	case models.JobTypeWorkItem:
		var item models.WorkItem
		if err := h.db.Select("id", "kind", "inventory_source_id").First(&item, "id = ?", jobID).Error; err != nil {
			return "", fmt.Errorf("reading work item %s: %w", jobID, err)
		}
		if item.Kind != models.WorkItemDynamicSourceSync || item.InventorySourceID == nil {
			return "", nil
		}
		var source models.AnsibleInventorySource
		if err := h.db.First(&source, "id = ?", *item.InventorySourceID).Error; err != nil {
			return "", fmt.Errorf("reading the inventory source of work item %s: %w", jobID, err)
		}
		if !source.UsesAzureCredential() {
			return "", nil
		}
		var credential models.AnsibleCredential
		err := h.db.First(&credential, "id = ?", *source.CredentialID).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return "", fmt.Errorf("reading the credential of inventory source %s: %w", source.ID, err)
		}
		if err == nil && credential.SignsInToAzure() {
			return credential.Name, nil
		}
	}
	return "", nil
}

// projectImageCollections are the collections the project of an Ansible job takes from the job image
// as it stands now; every other kind of job has none.
func (h *RunnerAgentHandler) projectImageCollections(kind models.JobType, jobID string) ([]string, error) {
	if kind != models.JobTypeAnsibleJob {
		return nil, nil
	}
	var project models.Project
	if err := h.db.Select("id", "ansible_image_collections").
		First(&project, "id = (?)", h.db.Model(&models.AnsibleJob{}).Select("project_id").Where("id = ?", jobID)).Error; err != nil {
		return nil, fmt.Errorf("reading the image collections of the project of %s: %w", jobID, err)
	}
	return project.AnsibleImageCollections, nil
}

// attemptImageCollections are the image collections the attempt was admitted with; none without a
// decision for it.
func attemptImageCollections(p models.JobPlacement, attempt int) []string {
	if p.Identity == nil || p.IdentityAttempt != max(attempt, 1) {
		return nil
	}
	return p.Identity.ImageCollections
}

// attemptImageName is the reference of the image a job runs in, for a message to the job's owner: the
// one recorded at its placement, else the run image it was admitted with, which may have been edited
// since. It is empty when neither is known.
func (h *RunnerAgentHandler) attemptImageName(p models.JobPlacement) string {
	if p.Image == "" && p.Identity != nil && p.Identity.RunImageID != nil {
		var image models.RunImage
		if err := h.db.First(&image, "id = ?", *p.Identity.RunImageID).Error; err == nil {
			return image.Reference()
		}
	}
	return p.Image
}

// attemptAdmitted reports whether an attempt was admitted (#1276, D1): its first job token
// committed, recording the attempt's decision, or it holds a token row without a decision, one
// started before decisions were recorded. The caller holds the job row's lock and passes the
// placement read under it; h's database and key service are bound to the caller's transaction.
func (h *RunnerAgentHandler) attemptAdmitted(kind models.JobType, jobID string, attempt int, placement models.JobPlacement) (bool, error) {
	if placement.IdentityAttempt == attempt && placement.Identity != nil {
		return true, nil
	}
	held, err := h.apiKeyService.HasJobToken(kind, jobID, attempt)
	if err != nil {
		return false, fmt.Errorf("checking for a job token of %s attempt %d: %w", jobID, attempt, err)
	}
	return held, nil
}

// errIdentityNotApplicable refuses a job's first token because the claiming launcher cannot apply
// the binding it resolves (#1113, D3, owner decision Q9).
var errIdentityNotApplicable = errors.New("identity not applicable")

// identityApplicable checks that the claiming launcher can run a job with binding b: a strict hosted
// launcher runs every job with the platform identity, on any driver, and only the Kubernetes driver
// applies a ServiceAccount. The refusal holds whatever release the launcher runs, because the API
// decides it.
func identityApplicable(runner *models.Runner, b *models.IdentityBinding) error {
	if runner.HostedStrict {
		return fmt.Errorf("%w: strict hosted isolation runs every job with the platform identity; identity binding %q cannot be used here",
			errIdentityNotApplicable, b.Name)
	}
	if runner.Driver != "kubernetes" {
		driver := runner.Driver
		if driver == "" {
			driver = "unreported"
		}
		return fmt.Errorf("%w: identity binding %q (%s) needs the kubernetes driver; this pool's launcher uses the %s driver; run the job on a Kubernetes pool or select no binding",
			errIdentityNotApplicable, b.Name, b.Mechanism, driver)
	}
	return nil
}

// bindingSnapshot is a binding as a decision records it.
func bindingSnapshot(b *models.IdentityBinding) *models.PlacementIdentity {
	ann := map[string]string{}
	for k, v := range b.Annotations {
		if s, ok := v.(string); ok {
			ann[k] = s
		}
	}
	id := b.ID
	return &models.PlacementIdentity{BindingID: &id, Name: b.Name, Mechanism: b.Mechanism, ServiceAccount: b.ServiceAccount, Annotations: ann, PerJobSA: b.PerJobSA, AzureSubscriptionID: b.AzureSubscriptionID}
}

// tokenIdentity is the identity a job token carries for a decision: nil for the platform identity.
func tokenIdentity(p *models.PlacementIdentity) *runnercontract.Identity {
	if p == nil || p.BindingID == nil {
		return nil
	}
	ann := make(map[string]string, len(p.Annotations))
	maps.Copy(ann, p.Annotations)
	return &runnercontract.Identity{BindingID: p.BindingID.String(), Mechanism: p.Mechanism, ServiceAccount: p.ServiceAccount, Annotations: ann, PerJob: p.PerJobSA}
}

// jobBinding resolves the identity binding a job runs with by the level rule and checks that its
// pool offers it (#933, D8, AC44). Nil is the platform identity; an error refuses the token,
// because a job must not run with an identity its pool does not offer. For a VCS inventory file
// sync it reads the inventory row once and returns its scope; whether the customer pool the sync is
// queued on still lets the inventory's project use it was decided at admission (#1276, D1).
func (h *RunnerAgentHandler) jobBinding(kind models.JobType, jobID string, pool *uuid.UUID) (*models.IdentityBinding, *models.PlacementScope, error) {
	var resolved *uuid.UUID
	var org uuid.UUID
	var scope *models.PlacementScope
	switch kind {
	case models.JobTypeTofuRun:
		var run models.Run
		if err := h.db.Preload("Workspace.Project.Organization").First(&run, "id = ?", jobID).Error; err != nil {
			return nil, nil, err
		}
		resolved, org = settings.EffectiveWorkspaceIdentity(&run.Workspace).Value, run.Workspace.Project.OrganizationID
	case models.JobTypeAnsibleJob:
		var job models.AnsibleJob
		if err := h.db.Preload("Project.Organization").First(&job, "id = ?", jobID).Error; err != nil {
			return nil, nil, err
		}
		var tmpl *models.AnsibleJobTemplate
		if job.TemplateID != nil {
			var t models.AnsibleJobTemplate
			if err := h.db.Select("id", "identity_binding_id").First(&t, "id = ?", *job.TemplateID).Error; err == nil {
				tmpl = &t
			} else if !errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, nil, fmt.Errorf("loading the job template: %w", err)
			}
		}
		resolved, org = settings.EffectiveTemplateIdentity(tmpl, &job.Project, &job.Project.Organization).Value, job.Project.OrganizationID
	case models.JobTypeWorkItem:
		var item models.WorkItem
		if err := h.db.First(&item, "id = ?", jobID).Error; err != nil {
			return nil, nil, err
		}
		org = item.OrganizationID
		// A dynamic-source sync runs with its source's identity and a VCS inventory file sync with
		// its inventory's, each resolved as it stands now (#1113, D2, Q5); every other sync runs
		// with the platform identity (#933, D2).
		switch {
		case item.Kind == models.WorkItemDynamicSourceSync && item.InventorySourceID != nil:
			var src models.AnsibleInventorySource
			if err := h.db.First(&src, "id = ?", *item.InventorySourceID).Error; err != nil {
				return nil, nil, err
			}
			project, org, err := ansible.SourceScope(h.db, &src)
			if err != nil {
				return nil, nil, err
			}
			resolved = settings.EffectiveSourceIdentity(&src, project, org).Value
		case item.Kind == models.WorkItemInventoryFileSync && item.InventoryID != nil:
			var inv models.AnsibleInventory
			if err := h.db.Select("id", "organization_id", "project_id", "identity_binding_id", "credential_id").First(&inv, "id = ?", *item.InventoryID).Error; err != nil {
				return nil, nil, err
			}
			// The customer pool's policy was checked at admission, under its share lock, before the
			// binding is resolved (#1276, D1).
			scope = &models.PlacementScope{ProjectID: inv.ProjectID}
			project, org, err := ansible.InventoryScope(h.db, &inv)
			if err != nil {
				return nil, nil, err
			}
			resolved = settings.EffectiveInventoryIdentity(&inv, project, org).Value
		default:
			return nil, nil, nil
		}
	}
	b, err := repository.NewIdentityBindingRepository(h.db).Offered(org, resolved, pool)
	if err != nil {
		return nil, nil, err
	}
	return b, scope, nil
}

// reportInventory stores what a customer launcher placing pods found in its job namespace.
func (h *RunnerAgentHandler) reportInventory(ctx context.Context, runner *models.Runner, entries []runnercontract.InventoryEntry, age time.Duration) {
	bindings := repository.NewIdentityBindingRepository(h.db.WithContext(ctx))
	reports := make([]repository.ObjectReport, 0, len(entries))
	for _, e := range entries {
		reports = append(reports, repository.ObjectReport{Kind: e.Kind, Namespace: e.Namespace, Name: e.Name, Present: e.Present, ManagedBy: e.ManagedBy, ExternalManager: e.ExternalManager})
	}
	if err := bindings.ReportInventory(*runner.AgentPoolID, reports, age); err != nil {
		logger.Warnf("storing the inventory of runner %s: %v", runner.ID, err)
	}
}

// ensurePoolObjects returns the ServiceAccounts and pull Secrets the pool needs (#933, D8).
func (h *RunnerAgentHandler) ensurePoolObjects(poolID uuid.UUID) ([]runnercontract.EnsureObject, error) {
	toCreate, err := repository.NewIdentityBindingRepository(h.db).ToCreate(poolID)
	if err != nil {
		return nil, nil
	}
	out := make([]runnercontract.EnsureObject, 0, len(toCreate))
	for _, b := range toCreate {
		ann := map[string]string{}
		for k, v := range b.Annotations {
			if s, ok := v.(string); ok {
				ann[k] = s
			}
		}
		out = append(out, runnercontract.EnsureObject{Kind: "ServiceAccount", Name: b.ServiceAccount, PoolID: b.AgentPoolID.String(), Annotations: ann})
	}
	secrets, err := h.pullSecretsToCreate(poolID)
	if err != nil {
		return nil, err
	}
	return append(out, secrets...), nil
}

// pullSecretsToCreate are the create-mode registry pull Secrets of the pool, each with the
// credential of the organization registry credential it is built from (#933, D8). One whose
// credential is gone is left out: there is nothing to write it from.
func (h *RunnerAgentHandler) pullSecretsToCreate(poolID uuid.UUID) ([]runnercontract.EnsureObject, error) {
	pulls, err := repository.NewPullSecretRepository(h.db).ToCreate(poolID)
	if err != nil {
		logger.Warnf("listing the pull Secrets of pool %s: %v", poolID, err)
		return nil, nil
	}
	var out []runnercontract.EnsureObject
	for _, p := range pulls {
		if p.RegistryCredentialID == nil {
			continue
		}
		var cred models.AnsibleCredential
		if err := h.db.First(&cred, "id = ? AND organization_id = ? AND type = ?", *p.RegistryCredentialID, p.OrganizationID, models.CredentialTypeRegistry).Error; err != nil {
			logger.Warnf("pull Secret %s: its registry credential is gone", p.ID)
			continue
		}
		password, err := ansible.OpenCredentialSecret(&cred, "password", cred.Password, h.openSecret)
		if err != nil {
			return nil, fmt.Errorf("decrypting the registry credential for pull Secret %q of pool %s: %w", p.SecretName, poolID, err)
		}
		out = append(out, runnercontract.EnsureObject{Kind: "Secret", Name: p.SecretName, PoolID: poolID.String(), Registry: p.Registry, Username: cred.Username, Password: password})
	}
	return out, nil
}

// hostedDepth is the pending work across the hosted pools of a hosted runner's group, nil for a
// customer runner (#933, D11, AC78).
func (h *RunnerAgentHandler) hostedDepth(runner *models.Runner) *runnercontract.HostedDepth {
	if !runner.IsHosted() {
		return nil
	}
	group := runner.HostedGroup
	if group == "" {
		group = "default"
	}
	tofu, ansible, items, err := repository.HostedDepth(h.db, group)
	if err != nil {
		logger.Warnf("reading the hosted depth of group %s: %v", group, err)
		return nil
	}
	return &runnercontract.HostedDepth{Group: group, Tofu: tofu, Ansible: ansible, WorkItems: items}
}

// HostedQueueDepth answers a hosted launcher with the pending work of its group's hosted pools,
// for an operator scaling hosted capacity (#933, D11, AC78).
//
// GET /api/v2/runner/queue-depth
func (h *RunnerAgentHandler) HostedQueueDepth(c *gin.Context) {
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	if !runner.IsHosted() {
		writeRunnerForbidden(c, "the hosted queue depth is read by a hosted launcher; an agent pool's depth is GET /agent-pools/:id/queue-depth")
		return
	}
	depth := h.hostedDepth(runner)
	if depth == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	c.JSON(http.StatusOK, depth)
}
