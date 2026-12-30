// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// admissionRefusal checks an unadmitted attempt against its customer pool's policy (#1276, D1) and
// returns the refusal message, or "" when the pool allows the attempt. Runs, Ansible jobs (#1377),
// file syncs, dynamic source syncs and prepare items on a customer pool are checked; every other kind,
// and the hosted pool, are not. The
// pool's policy is read with PolicyFor, whose share lock the caller's transaction holds until it
// commits, so a concurrent revocation is ordered before or after the admission.
func (h *RunnerAgentHandler) admissionRefusal(kind models.JobType, jobID string, orgID uuid.UUID, pool *uuid.UUID) (string, error) {
	if pool == nil {
		return "", nil
	}
	// A pool's kind never changes, so it is read without a lock to skip hosted capacity.
	var poolKind struct{ Kind string }
	if err := h.db.Model(&models.AgentPool{}).Select("kind").Where("id = ?", *pool).Take(&poolKind).Error; err != nil {
		return "", fmt.Errorf("reading the pool of %s: %w", jobID, err)
	}
	if poolKind.Kind != models.AgentPoolKindCustomer {
		return "", nil
	}
	if kind == models.JobTypeAnsibleJob {
		return h.jobAdmissionRefusal(jobID, orgID, *pool)
	}
	if kind == models.JobTypeWorkItem {
		var item models.WorkItem
		if err := h.db.Select("id", "kind", "run_id", "inventory_id", "agent_pool_source").First(&item, "id = ?", jobID).Error; err != nil {
			return "", fmt.Errorf("reading work item %s: %w", jobID, err)
		}
		// A prepare item runs a command in the pool's network, so the pool must allow the run's
		// workspace as for the run itself (D4).
		if item.Kind == models.WorkItemConfigurationPrepare && item.RunID != nil {
			return h.runAdmissionRefusal(*item.RunID, orgID, *pool, deref(item.AgentPoolSource))
		}
		if item.InventoryID == nil || (item.Kind != models.WorkItemInventoryFileSync && item.Kind != models.WorkItemDynamicSourceSync) {
			return "", nil
		}
		policy, err := repository.NewAgentPoolRepository(h.db).PolicyFor(orgID, *pool, true)
		if err != nil {
			return "", fmt.Errorf("loading the policy of the pool of %s: %w", jobID, err)
		}
		var inv models.AnsibleInventory
		if err := h.db.Select("id", "name", "project_id").First(&inv, "id = ?", *item.InventoryID).Error; err != nil {
			return "", fmt.Errorf("reading the inventory of %s: %w", jobID, err)
		}
		if policy.AllowsInventory(inv.ProjectID) {
			return "", nil
		}
		project, err := h.projectName(inv.ProjectID)
		if err != nil {
			return "", err
		}
		return syncRefusal(policy.Name, &inv, project, deref(item.AgentPoolSource)), nil
	}
	var run models.Run
	if err := h.db.Select("id", "agent_pool_source").First(&run, "id = ?", jobID).Error; err != nil {
		return "", fmt.Errorf("reading run %s: %w", jobID, err)
	}
	return h.runAdmissionRefusal(jobID, orgID, *pool, deref(run.AgentPoolSource))
}

// runAdmissionRefusal is admissionRefusal for a run's workspace on a customer pool. source names the
// setting that chose the pool.
func (h *RunnerAgentHandler) runAdmissionRefusal(runID string, orgID, pool uuid.UUID, source string) (string, error) {
	var run models.Run
	if err := h.db.Select("id", "workspace_id").First(&run, "id = ?", runID).Error; err != nil {
		return "", fmt.Errorf("reading run %s: %w", runID, err)
	}
	var ws models.Workspace
	if err := h.db.Select("id", "name", "project_id").First(&ws, "id = ?", run.WorkspaceID).Error; err != nil {
		return "", fmt.Errorf("reading the workspace of %s: %w", runID, err)
	}
	policy, err := repository.NewAgentPoolRepository(h.db).PolicyFor(orgID, pool, true)
	if err != nil {
		return "", fmt.Errorf("loading the policy of the pool of %s: %w", runID, err)
	}
	allowed, excluded := policy.AllowsWorkspace(ws.ID, &ws.ProjectID)
	if allowed {
		return "", nil
	}
	project, err := h.projectName(&ws.ProjectID)
	if err != nil {
		return "", err
	}
	return runRefusal(policy.Name, ws.Name, project, source, excluded), nil
}

// jobAdmissionRefusal is admissionRefusal for an Ansible job on a customer pool (#1377): the pool must
// let the job's project use it, the rule the launch checked.
func (h *RunnerAgentHandler) jobAdmissionRefusal(jobID string, orgID, pool uuid.UUID) (string, error) {
	var job models.AnsibleJob
	if err := h.db.Select("id", "project_id", "template_id", "agent_pool_source").First(&job, "id = ?", jobID).Error; err != nil {
		return "", fmt.Errorf("reading Ansible job %s: %w", jobID, err)
	}
	policy, err := repository.NewAgentPoolRepository(h.db).PolicyFor(orgID, pool, true)
	if err != nil {
		return "", fmt.Errorf("loading the policy of the pool of %s: %w", jobID, err)
	}
	if policy.AllowsInventory(&job.ProjectID) {
		return "", nil
	}
	project, err := h.projectName(&job.ProjectID)
	if err != nil {
		return "", err
	}
	// The template may have been deleted since the launch.
	var templates []models.AnsibleJobTemplate
	if job.AgentPoolSource == models.AgentPoolSourceTemplate && job.TemplateID != nil {
		if err := h.db.Select("id", "name").Where("id = ?", *job.TemplateID).Limit(1).Find(&templates).Error; err != nil {
			return "", fmt.Errorf("reading the job template of %s: %w", jobID, err)
		}
	}
	template := ""
	if len(templates) > 0 {
		template = templates[0].Name
	}
	return jobRefusal(policy.Name, project, template, job.AgentPoolSource), nil
}

func (h *RunnerAgentHandler) projectName(id *uuid.UUID) (string, error) {
	if id == nil {
		return "", nil
	}
	var p models.Project
	if err := h.db.Select("id", "name").First(&p, "id = ?", *id).Error; err != nil {
		return "", fmt.Errorf("reading project %s: %w", *id, err)
	}
	return p.Name, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// unknownSetting is the remedy's setting when the attempt recorded no source, one queued before
// sources were recorded (#1276, D3).
const unknownSetting = "the setting that selects the pool"

// runRefusal is the D3 message for a run (#1276, D3).
func runRefusal(pool, workspace, project, source string, excluded bool) string {
	subject := fmt.Sprintf("workspace %q", workspace)
	var remedy string
	switch {
	case excluded:
		setting := map[string]string{
			models.AgentPoolSourceWorkspace:           "the workspace's agent pool",
			models.AgentPoolSourceProjectDefault:      fmt.Sprintf("the default agent pool of project %q", project),
			models.AgentPoolSourceOrganizationDefault: "the organization's default agent pool",
		}[source]
		if setting == "" {
			setting = unknownSetting
		}
		remedy = "Remove the workspace from the pool's excluded workspaces, or change " + setting + "."
	case source == models.AgentPoolSourceWorkspace:
		remedy = "Allow the workspace or its project on the pool, or change the workspace's agent pool."
	case source == models.AgentPoolSourceProjectDefault:
		remedy = fmt.Sprintf("Allow the workspace or its project on the pool, change the default agent pool of project %q, or set the workspace's own execution mode.", project)
	case source == models.AgentPoolSourceOrganizationDefault:
		remedy = "Allow the workspace or its project on the pool, change the organization's default agent pool, or set the workspace's own execution mode."
	default:
		remedy = "Allow it on the pool, or change " + unknownSetting + "."
	}
	return fmt.Sprintf("Agent pool %q no longer allows %s. %s", pool, subject, remedy)
}

// syncRefusal is the D3 message for a file sync or a dynamic source sync (#1276, D3).
func syncRefusal(pool string, inv *models.AnsibleInventory, project, source string) string {
	setting := map[string]string{
		models.AgentPoolSourceInventoryBinding:    fmt.Sprintf("the identity binding of inventory %q", inv.Name),
		models.AgentPoolSourceProjectBinding:      fmt.Sprintf("the identity binding of project %q", project),
		models.AgentPoolSourceOrgBinding:          "the identity binding of the organization",
		models.AgentPoolSourceProjectDefault:      fmt.Sprintf("the default agent pool of project %q", project),
		models.AgentPoolSourceOrganizationDefault: "the default agent pool of the organization",
	}[source]
	if inv.ProjectID == nil {
		if setting == "" {
			setting = unknownSetting
		}
		return fmt.Sprintf("Agent pool %q no longer allows inventory %q, which belongs to no project. Make the pool available to the whole organization, or change %s.", pool, inv.Name, setting)
	}
	subject := fmt.Sprintf("the project %q of inventory %q", project, inv.Name)
	if setting == "" {
		return fmt.Sprintf("Agent pool %q no longer allows %s. Allow it on the pool, or change %s.", pool, subject, unknownSetting)
	}
	return fmt.Sprintf("Agent pool %q no longer allows %s. Allow the project on the pool, or change %s.", pool, subject, setting)
}

// jobRefusal is the refusal message for an Ansible job (#1377). template is empty when the job has
// none or it was deleted.
func jobRefusal(pool, project, template string, source models.AgentPoolSource) string {
	remedy := "Allow the project on the pool, or "
	switch source {
	case models.AgentPoolSourceJob:
		remedy += "launch the job on another pool."
	case models.AgentPoolSourceTemplate:
		if template == "" {
			remedy += "launch the job on another pool."
		} else {
			remedy += fmt.Sprintf("change the agent pool of job template %q.", template)
		}
	case models.AgentPoolSourceProject:
		remedy += fmt.Sprintf("change the default agent pool of project %q.", project)
	case models.AgentPoolSourceOrganization:
		remedy += "change the default agent pool of the organization."
	case models.AgentPoolSourceHosted:
		fallthrough
	default:
		// A job from before the source was stored (#1376).
		remedy = "Allow it on the pool, or change " + unknownSetting + "."
	}
	return fmt.Sprintf("Agent pool %q no longer allows project %q. %s", pool, project, remedy)
}

// settleRefusal ends a refused attempt in the token request's transaction, which h is bound to
// (#1276, D2): what a failed start runs, with the refusal message, then the runner's load is
// recomputed. No token is minted and no decision recorded.
func (h *RunnerAgentHandler) settleRefusal(jobID string, runnerID uuid.UUID, attempt int, message string) error {
	if err := refusePreparation(h.db, jobID, message); err != nil {
		return fmt.Errorf("settling the refused attempt of %s: %w", jobID, err)
	}
	kind, _, err := failStartedClaim(h.db, jobID, JobCompleteRequest{Attempt: attempt, Status: "failed", ErrorMessage: message})
	if err != nil {
		return fmt.Errorf("settling the refused attempt of %s: %w", jobID, err)
	}
	if err := h.apiKeyService.RevokeJobTokens(kind, jobID); err != nil {
		return fmt.Errorf("revoking the job tokens of %s: %w", jobID, err)
	}
	return updateRunnerAfterClaim(h.db, runnerID)
}

// refusePreparation ends what waits for a refused prepare item with the refusal itself, the text a
// refused run gets (D4), before its failed start is settled. Another job is left alone.
func refusePreparation(tx *gorm.DB, jobID, message string) error {
	if !isWorkItem(jobID) {
		return nil
	}
	item, err := repository.NewWorkItemRepository(tx).GetByID(jobID)
	if err != nil {
		return fmt.Errorf("reading work item %s: %w", jobID, err)
	}
	if item.Kind != models.WorkItemConfigurationPrepare {
		return nil
	}
	return ansible.FailPreparation(tx, item, message)
}

// jobTokenAttempts bounds how often a token request's transaction is run again after PostgreSQL
// aborted it as a deadlock victim or a serialization failure (#1276, D1).
const jobTokenAttempts = 3

// retryableTx reports whether err, or an error a statement of the transaction met, is one
// PostgreSQL resolves by running the transaction again: 40P01 or 40001.
func retryableTx(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "40P01" || pg.Code == "40001")
}

// txErrorWatch is a GORM logger that remembers the first retryable error any statement of one
// transaction met, which the handler's coded answers would otherwise hide.
type txErrorWatch struct {
	logger.Interface
	seen error
}

func (w *txErrorWatch) LogMode(level logger.LogLevel) logger.Interface {
	w.Interface = w.Interface.LogMode(level)
	return w
}

func (w *txErrorWatch) Trace(ctx context.Context, begin time.Time, fc func() (string, int64), err error) {
	if w.seen == nil && retryableTx(err) {
		w.seen = err
	}
	w.Interface.Trace(ctx, begin, fc, err)
}

// heldAnswer keeps a token request's answer until its transaction's outcome is known, so exactly
// one answer is written: after commit, or after the last attempt (#1276, D1).
type heldAnswer struct {
	gin.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

func newHeldAnswer(w gin.ResponseWriter) *heldAnswer {
	return &heldAnswer{ResponseWriter: w, header: http.Header{}}
}

func (a *heldAnswer) Header() http.Header { return a.header }
func (a *heldAnswer) WriteHeader(code int) {
	if a.status == 0 {
		a.status = code
	}
}

func (a *heldAnswer) WriteHeaderNow() {
	if a.status == 0 {
		a.status = http.StatusOK
	}
}

func (a *heldAnswer) Write(b []byte) (int, error) {
	a.WriteHeaderNow()
	return a.body.Write(b)
}
func (a *heldAnswer) WriteString(s string) (int, error) { return a.Write([]byte(s)) }
func (a *heldAnswer) Written() bool                     { return a.status != 0 }
func (a *heldAnswer) Status() int {
	if a.status == 0 {
		return http.StatusOK
	}
	return a.status
}
func (a *heldAnswer) Size() int { return a.body.Len() }

// flush writes the held answer to the real writer.
func (a *heldAnswer) flush() {
	dst := a.ResponseWriter.Header()
	for k, v := range a.header {
		dst[k] = v
	}
	a.ResponseWriter.WriteHeader(a.Status())
	_, _ = a.ResponseWriter.Write(a.body.Bytes())
}

// errJobAdmitted refuses a failed-start report sent with the launcher key for an attempt that was
// admitted (#1276, D2).
var errJobAdmitted = errors.New("job attempt admitted")

// startupFailureRefusal decides a failed-start report sent with the launcher key, in its
// transaction and under the claim's lock (#1276, D2): errJobAdmitted when the attempt was admitted,
// else the refusal message when the attempt's pool no longer admits it, or "" to settle with the
// launcher's text.
func (h *RunnerAgentHandler) startupFailureRefusal(id string, attempt int) (string, error) {
	var (
		kind      models.JobType
		pool      *uuid.UUID
		placement models.JobPlacement
	)
	switch {
	case isWorkItem(id):
		var item models.WorkItem
		if err := h.db.First(&item, "id = ?", id).Error; err != nil {
			return "", err
		}
		kind, pool, placement = models.JobTypeWorkItem, item.AgentPoolID, item.Placement
	case strings.HasPrefix(id, "run-"):
		var run models.Run
		if err := h.db.First(&run, "id = ?", id).Error; err != nil {
			return "", err
		}
		kind, pool, placement = models.JobTypeTofuRun, run.AgentPoolID, run.Placement
	default:
		jobID, err := uuid.Parse(id)
		if err != nil {
			return "", errInvalidRunnerJobID
		}
		var job models.AnsibleJob
		if err := h.db.Select("id", "agent_pool_id", "placement_identity_attempt", "placement_identity").First(&job, "id = ?", jobID).Error; err != nil {
			return "", err
		}
		kind, pool, placement = models.JobTypeAnsibleJob, job.AgentPoolID, job.Placement
	}
	admitted, err := h.attemptAdmitted(kind, id, attempt, placement)
	if err != nil {
		return "", err
	}
	if admitted {
		return "", errJobAdmitted
	}
	orgID, err := h.jobOrganizationID(id)
	if err != nil {
		return "", err
	}
	return h.admissionRefusal(kind, id, orgID, pool)
}
