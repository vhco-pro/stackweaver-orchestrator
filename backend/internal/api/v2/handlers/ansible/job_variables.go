// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"os"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

// variableSetReads says whose variable sets a caller may read, of the two owners whose sets reach a job.
type variableSetReads struct{ organization, project bool }

// jobReader shows jobs to one caller. It remembers what the caller may read of each project and
// template, so a list asks once for each.
type jobReader struct {
	ctx         context.Context
	userID      uuid.UUID
	rbacService *rbac.Service
	projectRepo *repository.ProjectRepository
	reads       map[uuid.UUID]variableSetReads
	limits      map[uuid.UUID]bool // whether the caller may read the time limit setting of a template or project
}

func newJobReader(ctx context.Context, userID uuid.UUID, rbacService *rbac.Service, projectRepo *repository.ProjectRepository) *jobReader {
	return &jobReader{ctx: ctx, userID: userID, rbacService: rbacService, projectRepo: projectRepo, reads: map[uuid.UUID]variableSetReads{}, limits: map[uuid.UUID]bool{}}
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

// timeoutLevel returns where the job's time limit was set, as the caller may know it. The level says
// something about a setting, so it follows that setting's own read, the one effective settings makes:
// the job's template, or its project for a job without one. The operator's maximum is public. A failed
// check counts as no access.
func (r *jobReader) timeoutLevel(job *models.AnsibleJob) string {
	level := string(settings.JobTimeLimit(job, settings.RunTimeoutLimits(os.Getenv)).Level)
	if level == "" || level == string(settings.LevelMaximum) {
		return level
	}
	owner, kind, permission := job.ProjectID, rbac.ResourceTypeProject, rbac.PermissionProjectRead
	if job.TemplateID != nil {
		owner, kind, permission = *job.TemplateID, rbac.ResourceTypeAnsibleJobTemplate, rbac.PermissionAnsibleJobTemplateRead
	}
	may, known := r.limits[owner]
	if !known {
		var err error
		may, err = r.rbacService.CheckResourcePermission(r.ctx, r.userID, kind, owner.String(), permission, &job.ProjectID)
		if err != nil {
			logger.Warnf("Withholding the time limit's level of job %s: checking access to its setting: %v", job.ID, err)
			may = false
		}
		r.limits[owner] = may
	}
	if !may {
		return ""
	}
	return level
}

// one formats a job for its reader.
func (r *jobReader) one(job *models.AnsibleJob) jobResource {
	return formatJobResponse(job, r.of(job), r.timeoutLevel(job))
}

// all formats a list of jobs for its reader.
func (r *jobReader) all(jobs []models.AnsibleJob) []jobResource {
	out := make([]jobResource, len(jobs))
	for i := range jobs {
		out[i] = r.one(&jobs[i])
	}
	return out
}
