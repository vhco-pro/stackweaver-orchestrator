// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SetAllowedRegistries sets images.allowed_registries, which a job's run image is checked against at
// job start as it is at save (#933, D6, AC29).
func (h *RunnerAgentHandler) SetAllowedRegistries(allowed []string) { h.allowedRegistries = allowed }

// errImageNotAllowed refuses a job whose run image's registry images.allowed_registries does not
// list (#933, D6, AC29).
var errImageNotAllowed = errors.New("not allowed")

// errRunImageGone refuses a job whose launch bound it to a run image that was deleted since, or that is of
// another organization or engine now: the job never runs in another image than its launch's.
var errRunImageGone = errors.New("the run image this job was launched with no longer exists, or its project may no longer use it; launch the job template, or start a new job, to run with the current run image")

// imageLevelLaunch is the level of a run image a job kept from its launch while the template, the
// project and the organization select another one now.
const imageLevelLaunch = "launch"

// jobImage resolves the run image a job's level rule selects (#933, D0, D6) and records it on the
// job's placement record with the level it came from; nil runs the platform image. A sync other
// than a dynamic source's runs the platform image (D2). An Ansible job whose launch recorded its run
// image is placed with that one (#1616). When the job's pool offers a pull Secret
// for the image's registry, the image names it (D8).
func (h *RunnerAgentHandler) jobImage(kind models.JobType, jobID string, pool *uuid.UUID) (*runnercontract.JobImage, error) {
	var resolved settings.Resolved[*uuid.UUID]
	var table any
	var org uuid.UUID
	bound := false
	switch kind {
	case models.JobTypeTofuRun:
		var run models.Run
		if err := h.db.Preload("Workspace.Project.Organization").First(&run, "id = ?", jobID).Error; err != nil {
			return nil, err
		}
		resolved, table = settings.EffectiveWorkspaceRunImage(&run.Workspace), &models.Run{}
	case models.JobTypeAnsibleJob:
		var job models.AnsibleJob
		if err := h.db.Preload("Project.Organization").First(&job, "id = ?", jobID).Error; err != nil {
			return nil, err
		}
		var tmpl *models.AnsibleJobTemplate
		if job.TemplateID != nil {
			var t models.AnsibleJobTemplate
			if err := h.db.Select("id", "run_image_id").First(&t, "id = ?", *job.TemplateID).Error; err == nil {
				tmpl = &t
			} else if !errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, fmt.Errorf("loading the job template: %w", err)
			}
		}
		resolved, table = settings.EffectiveTemplateRunImage(tmpl, &job.Project, &job.Project.Organization), &models.AnsibleJob{}
		org = job.Project.OrganizationID
		if bound = job.RunImageBound; bound {
			if resolved.Value == nil || job.RunImageID == nil || *resolved.Value != *job.RunImageID {
				resolved.Level = imageLevelLaunch
			}
			resolved.Value = job.RunImageID
		}
	case models.JobTypeWorkItem:
		var item models.WorkItem
		if err := h.db.First(&item, "id = ?", jobID).Error; err != nil {
			return nil, err
		}
		if item.Kind != models.WorkItemDynamicSourceSync || item.InventorySourceID == nil {
			return nil, nil //nolint:nilnil // the platform image
		}
		var src models.AnsibleInventorySource
		if err := h.db.First(&src, "id = ?", *item.InventorySourceID).Error; err != nil {
			return nil, err
		}
		project, owner, err := ansible.SourceScope(h.db, &src)
		if err != nil {
			return nil, err
		}
		resolved, table = settings.EffectiveSourceRunImage(&src, project, owner), &models.WorkItem{}
	}
	if resolved.Value == nil {
		return nil, nil //nolint:nilnil // the platform image
	}
	img, err := h.usableRunImage(*resolved.Value, org, bound)
	if err != nil || img == nil {
		return nil, err
	}
	out, err := h.placedRunImage(img, string(resolved.Level), pool)
	if err != nil {
		return nil, err
	}
	if table != nil {
		if err := h.db.Model(table).Where("id = ?", jobID).Updates(map[string]any{
			"placement_image": out.Ref, "placement_image_digest": img.Digest, "placement_image_level": out.Level,
		}).Error; err != nil {
			logger.Warnf("recording the run image of %s: %v", jobID, err)
		}
	}
	return out, nil
}

// usableRunImage reads a run image a job is placed with and checks its registry. A bound image is the one
// an Ansible job's launch kept: it must still be an Ansible image of the job's organization org, or the
// error is errRunImageGone. Any other image that was deleted reads as nil, the platform image.
func (h *RunnerAgentHandler) usableRunImage(id, org uuid.UUID, bound bool) (*models.RunImage, error) {
	query := h.db.Where("id = ?", id)
	if bound {
		query = query.Where("organization_id = ? AND kind = ?", org, models.RunImageKindAnsible)
	}
	var img models.RunImage
	switch err := query.First(&img).Error; {
	case errors.Is(err, gorm.ErrRecordNotFound) && bound:
		return nil, errRunImageGone
	case errors.Is(err, gorm.ErrRecordNotFound):
		return nil, nil //nolint:nilnil // a deleted image defers to the platform image
	case err != nil:
		return nil, err
	}
	if !settings.RegistryAllowed(img.Image, h.allowedRegistries) {
		return nil, fmt.Errorf("the run image %s (%s) comes from a registry images.allowed_registries does not list (%s): %w", img.Name, img.Image, strings.Join(h.allowedRegistries, ", "), errImageNotAllowed)
	}
	return &img, nil
}

// recordedJobImage is the run image an admitted attempt's decision recorded, rebuilt from its
// run_images row without resolving the level rule again or writing anything (#1276, D1): nil for the
// platform image, or for an image deleted since that the job's launch did not keep (usableRunImage). The
// level is the one the placement record kept.
func (h *RunnerAgentHandler) recordedJobImage(placement models.JobPlacement, pool *uuid.UUID, org uuid.UUID, bound bool) (*runnercontract.JobImage, error) {
	if placement.Identity == nil || placement.Identity.RunImageID == nil {
		return nil, nil //nolint:nilnil // the platform image
	}
	img, err := h.usableRunImage(*placement.Identity.RunImageID, org, bound)
	if err != nil || img == nil {
		return nil, err
	}
	return h.placedRunImage(img, placement.ImageLevel, pool)
}

// placedRunImage is a run image as a launcher places it, with the pull Secret the job's pool offers for
// its registry.
func (h *RunnerAgentHandler) placedRunImage(img *models.RunImage, level string, pool *uuid.UUID) (*runnercontract.JobImage, error) {
	out := &runnercontract.JobImage{
		ID: img.ID.String(), Ref: img.Reference(), Digest: img.Digest, Level: level,
		Kind: img.Kind, PullCredential: img.RegistryCredentialID != nil,
	}
	if pool != nil {
		ps, err := repository.NewPullSecretRepository(h.db).ForRegistry(*pool, imageRegistryHost(img.Image))
		if err != nil {
			return nil, err
		}
		if ps != nil {
			out.PullSecret = ps.SecretName
		}
	}
	return out, nil
}

// SetPreparationTools replaces the tool definitions, with the images the operator chose (D3).
func (h *RunnerAgentHandler) SetPreparationTools(tools preparation.Table) { h.tools = &tools }

// preparationTools are the tool definitions, the default ones unless others were set.
func (h *RunnerAgentHandler) preparationTools() preparation.Table {
	if h.tools != nil {
		return *h.tools
	}
	return preparation.DefaultTable()
}

// toolchainDigests names the toolchain images in use, so that a launcher keeps their copies.
func (h *RunnerAgentHandler) toolchainDigests() []string {
	digests := []string{}
	for _, d := range h.preparationTools().All() {
		for _, image := range d.Toolchains {
			digests = append(digests, referenceDigest(image.Reference))
		}
	}
	slices.Sort(digests)
	return slices.Compact(digests)
}

// referenceDigest is the digest an image reference names, "" when it names none. A platform image is
// known by no other: the API asks no registry.
func referenceDigest(reference string) string {
	_, digest, _ := strings.Cut(reference, "@")
	return digest
}

// preparationImages resolves what a prepare item runs in (D3): the workspace's own preparation image
// as the version recorded it, else the image of the tool's definition, which the operator may have
// replaced, with the toolchain that image needs. It never takes the workspace's run image. What was
// chosen is recorded on the preparation, which starts, and on the work item.
func (h *RunnerAgentHandler) preparationImages(ctx context.Context, item *models.WorkItem, orgID uuid.UUID, pool *uuid.UUID) (image, toolchain *runnercontract.JobImage, err error) {
	p, err := preparationOf(ctx, h.db, item)
	if err != nil {
		return nil, nil, err
	}
	if image, err = h.ownPreparationImage(p.ConfigurationVersion, orgID, pool); err != nil {
		return nil, nil, err
	}
	toolchainDigest := ""
	if image == nil {
		definition, ok := h.preparationTools().Lookup(p.Tool)
		if !ok {
			return nil, nil, fmt.Errorf("there is no tool %q: %w", p.Tool, preparation.ErrNoDefaultImage)
		}
		defaults, err := definition.DefaultImages(p.Language, recordedPackageManager(p, p.ConfigurationVersion))
		if err != nil {
			return nil, nil, err
		}
		image = preparationDefaultImage(defaults.Language.Reference)
		if defaults.Toolchain.Reference != "" {
			toolchain = preparationDefaultImage(defaults.Toolchain.Reference)
			toolchainDigest = toolchain.Digest
		}
	}
	if err := repository.NewPreparationRepository(h.db).Start(ctx, p.ID, image.Ref, image.Digest, toolchainDigest); err != nil {
		return nil, nil, err
	}
	if err := h.db.Model(&models.WorkItem{}).Where("id = ?", item.ID).Updates(map[string]any{
		"placement_image": image.Ref, "placement_image_digest": image.Digest, "placement_image_level": image.Level,
	}).Error; err != nil {
		logger.Warnf("recording the image of %s: %v", item.ID, err)
	}
	return image, toolchain, nil
}

// ownPreparationImage is the organization's run image the version recorded for its preparation, or nil
// when it recorded none or the image was deleted since.
func (h *RunnerAgentHandler) ownPreparationImage(cv *models.ConfigurationVersion, orgID uuid.UUID, pool *uuid.UUID) (*runnercontract.JobImage, error) {
	if cv.PreparationSettings == nil || cv.PreparationSettings.RunImageID == nil {
		return nil, nil //nolint:nilnil // the default image
	}
	id := *cv.PreparationSettings.RunImageID
	var owned int64
	if err := h.db.Model(&models.RunImage{}).Where("id = ? AND organization_id = ?", id, orgID).Count(&owned).Error; err != nil {
		return nil, fmt.Errorf("reading the preparation image %s: %w", id, err)
	}
	if owned == 0 {
		return nil, nil //nolint:nilnil // a deleted image defers to the default
	}
	img, err := h.usableRunImage(id, orgID, false)
	if err != nil || img == nil {
		return nil, err
	}
	return h.placedRunImage(img, string(settings.LevelWorkspace), pool)
}

// preparationDefaultImage is an image the platform chose for a preparation, which a launcher pulls
// with its own credential.
func preparationDefaultImage(reference string) *runnercontract.JobImage {
	return &runnercontract.JobImage{
		Ref: reference, Digest: referenceDigest(reference),
		Level: runnercontract.ImageLevelPreparationDefault, Kind: models.RunImageKindTofu,
	}
}

// pullCredentialClaim is what the pull-credential route reads of a job under its row lock.
type pullCredentialClaim struct {
	kind      models.JobType
	orgID     uuid.UUID
	runnerID  *uuid.UUID
	attempt   int
	active    bool
	placement models.JobPlacement
}

// lockPullCredentialClaim reads jobID FOR SHARE in tx with what the pull-credential route checks.
func lockPullCredentialClaim(tx *gorm.DB, jobID string, orgID uuid.UUID) (pullCredentialClaim, error) {
	locked := tx.Clauses(clause.Locking{Strength: "SHARE"})
	out := pullCredentialClaim{orgID: orgID}
	switch {
	case isWorkItem(jobID):
		var item models.WorkItem
		if err := locked.Select("id", "runner_id", "attempt", "status", "placement_identity_attempt", "placement_identity").First(&item, "id = ?", jobID).Error; err != nil {
			return out, err
		}
		out.kind, out.runnerID, out.attempt, out.placement = models.JobTypeWorkItem, item.RunnerID, item.Attempt, item.Placement
		out.active = item.Status == models.WorkItemStatusRunning
	case strings.HasPrefix(jobID, "run-"):
		var run models.Run
		if err := locked.Select("id", "runner_id", "attempt", "status", "claimed_phase", "placement_identity_attempt", "placement_identity").First(&run, "id = ?", jobID).Error; err != nil {
			return out, err
		}
		out.kind, out.runnerID, out.attempt, out.placement = models.JobTypeTofuRun, run.RunnerID, run.Attempt, run.Placement
		out.active = run.Status == models.RunStatusPlanning || run.Status == models.RunStatusApplying
		if run.ClaimedPhase != "" {
			out.active = (run.ClaimedPhase == "plan" && run.Status == models.RunStatusPlanning) || (run.ClaimedPhase == "apply" && run.Status == models.RunStatusApplying)
		}
	default:
		id, err := uuid.Parse(jobID)
		if err != nil {
			return out, gorm.ErrRecordNotFound
		}
		var job models.AnsibleJob
		if err := locked.Select("id", "runner_id", "attempt", "status", "placement_identity_attempt", "placement_identity").First(&job, "id = ?", id).Error; err != nil {
			return out, err
		}
		out.kind, out.runnerID, out.attempt, out.placement = models.JobTypeAnsibleJob, job.RunnerID, job.Attempt, job.Placement
		out.active = job.Status == models.AnsibleJobStatusRunning
	}
	return out, nil
}

// errPullCredentialAnswered marks a pull-credential refusal already written to the response.
var errPullCredentialAnswered = errors.New("pull credential refused")

// GetJobPullCredential serves the registry credential of the run image a job's admitted attempt was
// given (#1276, D4) to the launcher holding that attempt's claim, authenticated with its launcher
// key, never a job token. In one transaction it locks the job row FOR SHARE and checks, in order:
// the caller is the job's runner and, for a customer launcher, of the job's organization (403); the
// attempt query is the job's current active attempt (403 job-terminal); the attempt was admitted
// (409 job-terminal); its decision recorded an image with a registry credential (404). It writes
// nothing and never resolves the image again.
//
// GET /api/v2/runner/jobs/:id/pull-credential?attempt=<n>
func (h *RunnerAgentHandler) GetJobPullCredential(c *gin.Context) {
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	jobID := c.Param("id")
	attempt, err := strconv.Atoi(c.Query("attempt"))
	if err != nil || attempt <= 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "attempt must be the claim's attempt number")
		return
	}
	jobOrg, err := h.jobOrganizationID(jobID)
	if err != nil {
		writeRunnerJobReadError(c, err)
		return
	}
	var img models.RunImage
	var cred models.AnsibleCredential
	err = h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		claim, err := lockPullCredentialClaim(tx, jobID, jobOrg)
		if err != nil {
			writeRunnerJobReadError(c, err)
			return errPullCredentialAnswered
		}
		if claim.runnerID == nil || *claim.runnerID != runner.ID || (!runner.IsHosted() && runner.OrgID() != claim.orgID) {
			writeRunnerForbidden(c, "this launcher does not hold the job's claim")
			return errPullCredentialAnswered
		}
		if !claim.active || claim.attempt != attempt {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the attempt is not the job's current active claim")
			return errPullCredentialAnswered
		}
		scoped := *h
		scoped.db = tx
		scoped.apiKeyService = apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
		admitted, err := scoped.attemptAdmitted(claim.kind, jobID, attempt, claim.placement)
		if err != nil {
			return err
		}
		if !admitted {
			jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeJobTerminal, "Conflict", "the attempt has not been admitted; its first job token comes first")
			return errPullCredentialAnswered
		}
		if claim.placement.Identity == nil || claim.placement.Identity.RunImageID == nil {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "the attempt runs its engine's default job image")
			return errPullCredentialAnswered
		}
		if err := tx.First(&img, "id = ? AND organization_id = ?", *claim.placement.Identity.RunImageID, claim.orgID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "the attempt's run image is gone")
				return errPullCredentialAnswered
			}
			return err
		}
		if img.RegistryCredentialID == nil {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "the run image is pulled without a credential")
			return errPullCredentialAnswered
		}
		if err := tx.First(&cred, "id = ? AND organization_id = ? AND type = ?", *img.RegistryCredentialID, img.OrganizationID, models.CredentialTypeRegistry).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "the run image's registry credential is gone")
				return errPullCredentialAnswered
			}
			return err
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, errPullCredentialAnswered) && !c.Writer.Written() {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	password, err := ansible.OpenCredentialSecret(&cred, "password", cred.Password, h.openSecret)
	if err != nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	}
	c.JSON(http.StatusOK, runnercontract.PullCredential{Registry: imageRegistryHost(img.Image), Username: cred.Username, Password: password})
}

// imageRegistryHost is the registry an image reference names: its first component when it is a host,
// Docker Hub otherwise.
func imageRegistryHost(ref string) string {
	name := settings.NormalizedImageName(ref)
	host, _, _ := strings.Cut(name, "/")
	return host
}
