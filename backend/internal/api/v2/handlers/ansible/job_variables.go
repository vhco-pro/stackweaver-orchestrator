// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// variableSetReads says whose variable sets a caller may read, of the two owners whose sets reach a job.
type variableSetReads struct{ organization, project bool }

// jobReader shows jobs to one caller. It remembers what the caller may read in each project, so a list
// asks once per project.
type jobReader struct {
	ctx         context.Context
	userID      uuid.UUID
	rbacService *rbac.Service
	projectRepo *repository.ProjectRepository
	reads       map[uuid.UUID]variableSetReads
}

func newJobReader(ctx context.Context, userID uuid.UUID, rbacService *rbac.Service, projectRepo *repository.ProjectRepository) *jobReader {
	return &jobReader{ctx: ctx, userID: userID, rbacService: rbacService, projectRepo: projectRepo, reads: map[uuid.UUID]variableSetReads{}}
}

// of returns what the caller may read for the job. A failed check counts as no access: the job itself is
// already authorized, or even launched, and the answer says that variables are withheld.
func (r *jobReader) of(job *models.AnsibleJob) variableSetReads {
	if reads, ok := r.reads[job.ProjectID]; ok {
		return reads
	}
	var reads variableSetReads
	orgID := job.Project.OrganizationID
	if orgID == uuid.Nil {
		project, err := r.projectRepo.GetByID(job.ProjectID)
		if err != nil {
			logger.Warnf("Withholding the variables of job %s: reading its project: %v", job.ID, err)
			r.reads[job.ProjectID] = reads
			return reads
		}
		orgID = project.OrganizationID
	}
	// Reading a set depends on its owner alone.
	can := func(owner *uuid.UUID) bool {
		ok, err := r.rbacService.CheckVariableSetPermission(r.ctx, r.userID, &models.VariableSet{OrganizationID: orgID, ProjectID: owner}, "read")
		if err != nil {
			logger.Warnf("Withholding variables of job %s: checking variable set access: %v", job.ID, err)
		}
		return err == nil && ok
	}
	reads = variableSetReads{organization: can(nil), project: can(&job.ProjectID)}
	r.reads[job.ProjectID] = reads
	return reads
}

// shownExtraVars is a job's extra vars as the job API shows them: the stored values, and each sensitive
// variable's key with models.EncryptedPlaceholder in place of its value. Every name that a variable set
// the caller may not read defined is left out, whatever else set it, as in the template's effective
// variables; withheld says that something was. A job for which those names are unknown shows its
// variables only to a caller who may read the sets of both owners. An ad hoc command inherits nothing.
func shownExtraVars(job *models.AnsibleJob, reads variableSetReads) (shown models.JobExtraVars, withheld bool) {
	shown = make(models.JobExtraVars, len(job.ExtraVars)+len(job.SecretExtraVars))
	for k, v := range job.ExtraVars {
		shown[k] = v
	}
	for k := range job.SecretExtraVars {
		shown[k] = models.EncryptedPlaceholder
	}
	if job.VariableSetNames == nil {
		if job.JobType == models.AnsibleJobTypeAdHoc || len(shown) == 0 || (reads.organization && reads.project) {
			return shown, false
		}
		return models.JobExtraVars{}, true
	}
	hide := func(names []string) {
		for _, name := range names {
			delete(shown, name)
			withheld = true
		}
	}
	if !reads.organization {
		hide(job.VariableSetNames.Organization)
	}
	if !reads.project {
		hide(job.VariableSetNames.Project)
	}
	return shown, withheld
}

// one formats a job for its reader.
func (r *jobReader) one(job *models.AnsibleJob) jobResource { return formatJobResponse(job, r.of(job)) }

// all formats a list of jobs for its reader.
func (r *jobReader) all(jobs []models.AnsibleJob) []jobResource {
	out := make([]jobResource, len(jobs))
	for i := range jobs {
		out[i] = r.one(&jobs[i])
	}
	return out
}
