// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

// variableExplainer is the variable service's merge explanation.
type variableExplainer interface {
	ExplainVariablesForAnsibleJob(ctx context.Context, projectID uuid.UUID, templateID *uuid.UUID, templateExtraVars map[string]interface{}, jobExtraVars map[string]interface{}, jobSecretVars map[string]interface{}) (*variable.AnsibleVariableExplanation, error)
}

// EffectiveVariablesHandler serves GET /ansible/job-templates/:id/effective-variables: what a launch
// of the template without overrides passes to Ansible as extra vars, entry by entry, computed by the
// merge a launch uses (variable.Service.ExplainVariablesForAnsibleJob), and the names of the variables
// a job sets itself. Launch-time extra vars and the become password a machine credential adds at run
// time exist only per launch and are not in it.
type EffectiveVariablesHandler struct {
	templateRepo *repository.AnsibleJobTemplateRepository
	setRepo      *repository.VariableSetRepository
	variables    variableExplainer
	authService  *auth.Service
	rbacService  *rbac.Service
}

// NewEffectiveVariablesHandler returns the preview handler.
func NewEffectiveVariablesHandler(templateRepo *repository.AnsibleJobTemplateRepository, setRepo *repository.VariableSetRepository,
	variables variableExplainer, authService *auth.Service, rbacService *rbac.Service,
) *EffectiveVariablesHandler {
	return &EffectiveVariablesHandler{templateRepo: templateRepo, setRepo: setRepo, variables: variables, authService: authService, rbacService: rbacService}
}

// EffectiveVariablesMeta is the preview, sent as meta.effective-variables.
type EffectiveVariablesMeta struct {
	// Complete is false when a source could not be read; Reason names it.
	Complete bool    `json:"complete"`
	Reason   *string `json:"reason"`
	// Withheld is true when variable sets the caller may not read were left out, with every name
	// they define.
	Withheld bool                     `json:"withheld"`
	Entries  []EffectiveVariableEntry `json:"entries"`
	// JobVariables are the variables a job sets itself when it is queued, the same for every template.
	// Their values exist per job, and nothing stored under one of their names is passed to it.
	JobVariables []EffectiveJobVariable `json:"job-variables" doc:"The variables that describe a job to its play, which the platform sets when it is queued, and the condition under which a job has each. The list is the same for every template and has no values: they exist per job, and a play receives them as extra vars. A user name is a label its user can change and is not unique; the user_id identifies the user. The values are in the files the runner gets, not in the job resource. When a play prints one or a task result holds one, the name of its schedule or the email address of its user for example, it is in the job's output and events, which everyone who may read the job can read."`
}

// EffectiveJobVariable is a variable the platform gives a job, and when it does.
type EffectiveJobVariable struct {
	Name      string `json:"name"`
	Condition string `json:"condition"`
}

// EffectiveVariableEntry is one (name, source) entry of the merge.
type EffectiveVariableEntry struct {
	Name string `json:"name"`
	// Source is variable-set, template-variable or template-extra-vars.
	Source     string  `json:"source"`
	SourceID   *string `json:"source-id"`
	SourceName *string `json:"source-name"`
	Priority   bool    `json:"priority"`
	Sensitive  bool    `json:"sensitive"`
	// Value is null for a sensitive entry.
	Value        any                      `json:"value"`
	Wins         bool                     `json:"wins"`
	OverriddenBy *EffectiveVariableWinner `json:"overridden-by"`
	// Reserved is present, and true, when the name is one of the platform's (ReservedJobVariableNames), so
	// the entry is not passed to the job.
	Reserved bool `json:"reserved,omitempty" doc:"Present, and true, on an entry with a name that is reserved for a variable the platform sets. The entry is not passed to the job, also when the job has no value of its own for the name. An inventory or the playbook can still define a variable of that name then."`
}

// EffectiveVariableWinner names the source of the entry that overrides another.
type EffectiveVariableWinner struct {
	Source     string  `json:"source"`
	SourceName *string `json:"source-name"`
}

// lookupReasons says which source a preview is missing, without the internal error.
var lookupReasons = map[variable.VariableSource]string{
	variable.SourceVariableSet:      "the project's variable sets could not be read",
	variable.SourceTemplateVariable: "the template's variables could not be read",
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// effectiveVariablesMeta shapes an explanation for a caller who may read the variable sets for
// which readable is true. Every name an unreadable set defines is removed, with every source's entry
// for it, so neither its keys, values, provenance nor the winner of those names is disclosed.
func effectiveVariablesMeta(e *variable.AnsibleVariableExplanation, readable func(setID string) bool) EffectiveVariablesMeta {
	meta := EffectiveVariablesMeta{Complete: len(e.LookupErrors) == 0, Entries: []EffectiveVariableEntry{}, JobVariables: jobVariableCatalog()}
	if !meta.Complete {
		reason, ok := lookupReasons[e.LookupErrors[0].Source]
		if !ok {
			reason = "a variable source could not be read"
		}
		meta.Reason = &reason
	}
	hidden := map[string]bool{}
	for _, v := range e.Entries {
		if v.Source == variable.SourceVariableSet && !readable(v.SourceID) {
			hidden[v.Key] = true
		}
	}
	meta.Withheld = len(hidden) > 0
	for _, v := range e.Entries {
		if hidden[v.Key] {
			continue
		}
		entry := EffectiveVariableEntry{
			Name: v.Key, Source: string(v.Source), SourceID: optional(v.SourceID), SourceName: optional(v.SourceName),
			Priority: v.Priority, Sensitive: v.Sensitive, Wins: v.Wins,
			Reserved: ansible.ReservedJobVariableNames[v.Key],
		}
		if !v.Sensitive {
			entry.Value = v.Value
		}
		if !v.Wins && v.OverriddenBy >= 0 && v.OverriddenBy < len(e.Entries) {
			w := e.Entries[v.OverriddenBy]
			entry.OverriddenBy = &EffectiveVariableWinner{Source: string(w.Source), SourceName: optional(w.SourceName)}
		}
		meta.Entries = append(meta.Entries, entry)
	}
	return meta
}

func jobVariableCatalog() []EffectiveJobVariable {
	catalog := ansible.JobVariableCatalog()
	out := make([]EffectiveJobVariable, len(catalog))
	for i, v := range catalog {
		out[i] = EffectiveJobVariable(v)
	}
	return out
}

// Get - GET /ansible/job-templates/:id/effective-variables. Reading needs the template's read
// permission; each variable set's entries need that set's read permission.
func (h *EffectiveVariablesHandler) Get(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}
	tpl, err := h.templateRepo.GetByID(id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the job template")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	ctx := c.Request.Context()
	ok, err := h.rbacService.CheckAnsibleResourcePermission(ctx, user.ID, rbac.ResourceTypeAnsibleJobTemplate, tpl.ID.String(),
		rbac.PermissionAnsibleJobTemplateRead, &tpl.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, tpl.ProjectID, "You do not have permission to read this job template", "Job template not found")
		return
	}

	e, err := h.variables.ExplainVariablesForAnsibleJob(ctx, tpl.ProjectID, &tpl.ID, tpl.ExtraVars, nil, nil)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to compute the template's variables")
		return
	}
	readable, err := h.readableSets(ctx, user.ID, tpl.ProjectID, e)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	jsonapi.WriteMeta(c, http.StatusOK, map[string]EffectiveVariablesMeta{
		"effective-variables": effectiveVariablesMeta(e, func(setID string) bool { return readable[setID] }),
	})
}

// readableSets checks read permission on each variable set the explanation draws from, once per
// set, without writing a response.
func (h *EffectiveVariablesHandler) readableSets(ctx context.Context, userID, projectID uuid.UUID, e *variable.AnsibleVariableExplanation) (map[string]bool, error) {
	used := map[string]bool{}
	for _, v := range e.Entries {
		if v.Source == variable.SourceVariableSet {
			used[v.SourceID] = true
		}
	}
	readable := map[string]bool{}
	if len(used) == 0 {
		return readable, nil
	}
	// A failed read returns the sets it did read. The explanation already reports that failure as
	// incomplete, and a set this read missed is never marked readable, so its names are withheld.
	sets, _ := h.setRepo.ListByProject(projectID)
	for i := range sets {
		vs := &sets[i]
		if !used[vs.ID] {
			continue
		}
		ok, err := h.rbacService.CheckVariableSetPermission(ctx, userID, vs, "read")
		if err != nil {
			return nil, err
		}
		readable[vs.ID] = ok
	}
	return readable, nil
}

// Interface guard: the variable service is the explainer the routes wire in.
var _ variableExplainer = (*variable.Service)(nil)
