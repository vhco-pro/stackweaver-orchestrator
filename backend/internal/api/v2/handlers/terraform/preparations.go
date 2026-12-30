// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const preparationNotFound = "Preparation not found"

type preparationUnit struct {
	Name          string   `json:"name"`
	Directory     string   `json:"directory"`
	DependsOn     []string `json:"depends-on"`
	WorkspaceName string   `json:"workspace-name"`
}

type preparationAttributes struct {
	Tool           string            `json:"tool"`
	Language       string            `json:"language"`
	Command        string            `json:"command"`
	Directory      string            `json:"directory"`
	Image          string            `json:"image"`
	ImageDigest    string            `json:"image-digest"`
	Status         string            `json:"status"`
	ErrorMessage   string            `json:"error-message"`
	OutputWithheld bool              `json:"output-withheld,omitempty"`
	Units          []preparationUnit `json:"units"`
	CreatedAt      string            `json:"created-at"`
	StartedAt      *string           `json:"started-at"`
	FinishedAt     *string           `json:"finished-at"`
}

type preparationRelationships struct {
	Workspace jsonapi.Relationship `json:"workspace"`
}

// SetPreparations lets the run routes read preparations.
func (h *RunHandlerV2) SetPreparations(preparations *repository.PreparationRepository) {
	h.preparations = preparations
}

// authorizePreparation checks run read access and whether its diagnostics must be withheld.
func (h *RunHandlerV2) authorizePreparation(c *gin.Context) (p *models.Preparation, run *models.Run, outputWithheld, ok bool) {
	p, err := h.preparations.Get(c.Request.Context(), c.Param("id"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, preparationNotFound)
		return nil, nil, false, false
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the preparation")
		return nil, nil, false, false
	}
	runID, found, err := h.preparations.RunOf(c.Request.Context(), p)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the preparation")
		return nil, nil, false, false
	}
	if !found {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, preparationNotFound)
		return nil, nil, false, false
	}
	run, ok = h.authorizeRunUsing(c, runID, "read", preparationNotFound, h.runRepo.WithContext(c.Request.Context()).GetLiveRunWithoutPlan)
	if !ok {
		return nil, nil, false, false
	}
	outputWithheld = ProtectedPlanDeliveryEnabled() && !h.canReadRunOutput(c, run)
	return p, run, outputWithheld, true
}

// GetPreparation returns one preparation.
// GET /api/v2/preparations/:id
func (h *RunHandlerV2) GetPreparation(c *gin.Context) {
	p, run, outputWithheld, ok := h.authorizePreparation(c)
	if !ok {
		return
	}
	units := make([]preparationUnit, 0, len(p.Units))
	for _, u := range p.Units {
		units = append(units, preparationUnit{Name: u.Name, Directory: u.Directory, DependsOn: append([]string{}, u.DependsOn...), WorkspaceName: u.WorkspaceName})
	}
	errorMessage := p.ErrorMessage
	if outputWithheld {
		WithholdWorkItemDiagnostics(nil, &errorMessage)
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[preparationAttributes]{
		ID: p.ID, Type: "preparations",
		Attributes: preparationAttributes{
			Tool: p.Tool, Language: p.Language, Command: p.Command, Directory: p.Directory,
			Image: p.Image, ImageDigest: p.ImageDigest, Status: p.Status, Units: units,
			ErrorMessage: errorMessage, OutputWithheld: outputWithheld,
			CreatedAt: jsonapi.FormatTime(p.CreatedAt), StartedAt: jsonapi.FormatTimePtr(p.StartedAt),
			FinishedAt: jsonapi.FormatTimePtr(p.FinishedAt),
		},
		Relationships: preparationRelationships{Workspace: jsonapi.ToOne(run.WorkspaceID, "workspaces")},
	})
}

// GetPreparationOutput returns the command's log as text, from offset and at most limit bytes of it, as
// the plan log is read.
// GET /api/v2/preparations/:id/output
func (h *RunHandlerV2) GetPreparationOutput(c *gin.Context) {
	p, _, outputWithheld, ok := h.authorizePreparation(c)
	if !ok {
		return
	}
	if outputWithheld {
		c.Data(http.StatusOK, "text/plain; charset=utf-8", nil)
		return
	}
	output, err := h.preparations.Output(c.Request.Context(), p.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to read the preparation's output")
		return
	}
	offset, _ := strconv.Atoi(c.Query("offset"))
	limit, _ := strconv.Atoi(c.Query("limit"))
	c.Header("Cache-Control", "private, no-store")
	c.Data(http.StatusOK, "text/plain; charset=utf-8", sliceLogBytes([]byte(output), max(offset, 0), max(limit, 0)))
}

type preparationLanguage struct {
	Language       string `json:"language"`
	PackageManager string `json:"package-manager"`
	// Files are the files by which the language and package manager are recognized.
	Files   []string `json:"files"`
	Image   string   `json:"image"`
	Command string   `json:"command"`
}

type preparationToolAttributes struct {
	Name string `json:"name"`
	// Mark is the file name of the tool's mark.
	Mark    string   `json:"mark"`
	Markers []string `json:"markers"`
	// NeedsOwnSettings is set for a tool that has no default command and image.
	NeedsOwnSettings bool                  `json:"needs-own-settings"`
	Languages        []preparationLanguage `json:"languages"`
}

// ListPreparationTools returns the tools a workspace can use, with the images of this installation.
// GET /api/v2/preparation-tools
func (h *WorkspaceHandlerV2) ListPreparationTools(c *gin.Context) {
	tools := []jsonapi.Resource[preparationToolAttributes]{}
	for _, d := range h.preparationTools().All() {
		languages := make([]preparationLanguage, 0, len(d.Languages))
		for _, l := range d.Languages {
			languages = append(languages, preparationLanguage{
				Language: l.Name, PackageManager: l.PackageManager, Files: append([]string{}, l.Files...),
				Image: l.Image.Reference, Command: l.Command,
			})
		}
		tools = append(tools, jsonapi.Resource[preparationToolAttributes]{
			ID: d.ID, Type: "preparation-tools",
			Attributes: preparationToolAttributes{
				Name: d.Name, Mark: d.Mark, Markers: append([]string{}, d.Markers...),
				NeedsOwnSettings: d.NeedsOwnSettings(), Languages: languages,
			},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, tools, jsonapi.NewFullPageMeta(len(tools)))
}
