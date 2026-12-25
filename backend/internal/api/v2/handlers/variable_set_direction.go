// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// errVarsetDirects refuses a write that changes where the credentials of Ansible jobs are sent.
var errVarsetDirects = errors.New("the variable set directs the credentials of Ansible jobs")

// A variable set's env variables reach the Ansible jobs of the projects the set applies to: those
// launched from a job template, launched directly and relaunched. One that Ansible connects by or
// evaluates (ansible.CheckStoredVariable) decides where the credentials of those jobs are sent, so
// adding, changing or removing it, and changing where such a set applies, its name or whether it
// overrides, takes what directing a job template's credentials takes: credential read in each of
// those projects where a job template holds credentials or a job ran with some. A set that reaches
// no such project is edited as before, and so is every OpenTofu use of it.
//
// The permissions are read before the write's transaction, which holds no second connection, and
// the decision is taken inside it under the set's row lock (VariableSetRepository.Locked), so two
// writes on one set, one that adds the variable and one that attaches the project, cannot each
// pass on a state the other is about to change.

// varsetGuard is what the caller may direct, read before the write: the projects among those the
// set reaches, or would reach, in which they have credential read.
type varsetGuard struct {
	allowed map[uuid.UUID]bool
}

// guardVarset reads which of the projects the set reaches now, or would with global and also, the
// caller may direct. It refuses nothing. When it cannot tell, it writes a 500 and ok is false.
func (h *VariableSetHandlerV2) guardVarset(c *gin.Context, userID uuid.UUID, set *models.VariableSet, global bool, also []uuid.UUID) (g *varsetGuard, ok bool) {
	projects, err := repository.CredentialedProjects(h.variableSetRepo.DB().WithContext(c.Request.Context()), set, global || set.Global, also)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	g = &varsetGuard{allowed: make(map[uuid.UUID]bool, len(projects))}
	for i := range projects {
		allowed, err := h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(), userID, rbac.ResourceTypeAnsibleCredential, "", rbac.PermissionAnsibleCredentialRead, &projects[i],
		)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return nil, false
		}
		g.allowed[projects[i]] = allowed
	}
	return g, true
}

// holds decides, under the set's lock, a write that directs: errVarsetDirects when the set, as it
// will be with global and also, reaches a project the caller was not found able to direct. A
// project that came into reach after the permissions were read is one of those.
//
// A nil guard is a write whose request alone showed it directs nothing, so no permission was read
// for it; should it direct after all, it is refused.
func (g *varsetGuard) holds(tx *gorm.DB, set *models.VariableSet, global bool, also []uuid.UUID, directs bool) error {
	if !directs {
		return nil
	}
	if g == nil {
		return errVarsetDirects
	}
	projects, err := repository.CredentialedProjects(tx, set, global, also)
	if err != nil {
		return err
	}
	for _, project := range projects {
		if !g.allowed[project] {
			return errVarsetDirects
		}
	}
	return nil
}

func refuseVarsetDirection(c *gin.Context, change string) {
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", fmt.Sprintf(
		"%s: the variable set reaches Ansible jobs that hold credentials, and this needs permission to use credentials in their projects", change))
}

// readableVarsetValue is the stored value in plain text; ok is false for one that is not shown, a
// sensitive or an encrypted one. Such a value is never read to decide an answer, so no answer says
// anything about it: it counts as one that directs wherever a job would receive it.
func (h *VariableSetHandlerV2) readableVarsetValue(v *models.VariableSetVariable) (value string, ok bool) {
	if v.Encrypted || v.Sensitive {
		return "", false
	}
	return v.Value, true
}

// varsetProjectsChange reports, under the set's lock, whether attaching add and detaching remove
// changes the projects the set is attached to. replace, when not nil, is the whole list the set is
// to have instead. A request that leaves the list as it is changes nothing about where the set
// applies, so it takes no more than editing the set.
func varsetProjectsChange(tx *gorm.DB, setID string, add, remove []uuid.UUID, replace *[]uuid.UUID) (bool, error) {
	var attached []uuid.UUID
	if err := tx.Model(&models.VariableSetProject{}).Where("variable_set_id = ?", setID).Pluck("project_id", &attached).Error; err != nil {
		return false, fmt.Errorf("reading the projects of variable set %s: %w", setID, err)
	}
	has := make(map[uuid.UUID]bool, len(attached))
	for _, id := range attached {
		has[id] = true
	}
	if replace != nil {
		want := make(map[uuid.UUID]bool, len(*replace))
		for _, id := range *replace {
			want[id] = true
		}
		if len(want) != len(has) {
			return true, nil
		}
		for id := range want {
			if !has[id] {
				return true, nil
			}
		}
		return false, nil
	}
	for _, id := range add {
		if !has[id] {
			return true, nil
		}
	}
	for _, id := range remove {
		if has[id] {
			return true, nil
		}
	}
	return false, nil
}

// varsetVariableDirects reports whether a stored variable directs credentials. One whose value
// cannot be read counts as one that does.
func (h *VariableSetHandlerV2) varsetVariableDirects(v *models.VariableSetVariable) bool {
	if v.Category != "" && v.Category != "env" {
		return false // an OpenTofu variable reaches no Ansible job, readable or not
	}
	value, ok := h.readableVarsetValue(v)
	return !ok || ansible.CheckStoredVariable(v.Category, v.Key, value) != nil
}

// varsetDirects reports whether the set, read through tx, holds a variable that directs credentials.
func (h *VariableSetHandlerV2) varsetDirects(tx *gorm.DB, setID string) (bool, error) {
	var variables []models.VariableSetVariable
	if err := tx.Where("variable_set_id = ?", setID).Find(&variables).Error; err != nil {
		return false, fmt.Errorf("reading the variables of variable set %s: %w", setID, err)
	}
	for i := range variables {
		if h.varsetVariableDirects(&variables[i]) {
			return true, nil
		}
	}
	return false, nil
}

// varsetVariableChanges reports whether giving the stored variable a new key, value or category,
// each nil for none, changes where credentials are sent: the variable directs them before or after
// and is not the same after as before. A value sent for a variable whose value is not shown, an
// encrypted or a sensitive one, is always a change, so the answer never says whether a guess matched.
func (h *VariableSetHandlerV2) varsetVariableChanges(stored *models.VariableSetVariable, key, value, category *string) bool {
	before, readable := h.readableVarsetValue(stored)
	afterKey, afterValue, afterCategory := stored.Key, before, stored.Category
	if key != nil {
		afterKey = *key
	}
	if category != nil {
		afterCategory = *category
	}
	sameValue := value == nil || readable && !stored.Encrypted && !stored.Sensitive && *value == before
	if value != nil {
		afterValue = *value
	}
	if afterKey == stored.Key && afterCategory == stored.Category && sameValue {
		return false
	}
	// A value that cannot be read and is not replaced counts as one that directs wherever a job
	// would receive it, so giving it the env category is such a change.
	if !readable && value == nil && (afterCategory == "" || afterCategory == "env") {
		return true
	}
	return h.varsetVariableDirects(stored) || ansible.CheckStoredVariable(afterCategory, afterKey, afterValue) != nil
}
