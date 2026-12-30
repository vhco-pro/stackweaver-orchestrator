// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/gitargs"
)

// ErrTagRefused is why a tag publishes no version of a module, now or on a repeat: it is not a
// semantic version, the version exists, or the module does not publish the repository's tags.
var ErrTagRefused = errors.New("the tag publishes no version")

// TagChange is a tag that appeared in a repository.
type TagChange struct {
	Targets      []Target
	Provider     models.VCSProvider
	Repository   string
	RepositoryID string
	Tag          string
	Commit       string // peeled revision when the provider supplies one
}

// Tagged is what a tag reached.
type Tagged struct {
	Queued int // the captures it queued or found queued
	// Deleting names the modules that got none because their organization was being deleted.
	Deleting []string
}

// Tag queues the publication of a tag by every module that publishes the repository's tags through
// one of the targets. The error joins the captures
// that could not be created, which a repeat tries again; a refused tag is only logged.
func (d *Dispatcher) Tag(ctx context.Context, c TagChange) (tagged Tagged, err error) {
	switch c.Provider { //nolint:exhaustive // only Azure DevOps and Generic Git have distinct name rules
	case models.VCSProviderAzureDevOps:
		project, name, ok := strings.Cut(c.Repository, "/")
		if !ok || !gitargs.ValidRepositorySegment(project) || !gitargs.ValidRepositorySegment(name) {
			return tagged, fmt.Errorf("%w: invalid repository name", ErrTagRefused)
		}
	case models.VCSProviderGit:
		// The polled repository is already scoped to its connection.
	default:
		if !gitargs.RepoFullNameRe.MatchString(c.Repository) {
			return tagged, fmt.Errorf("%w: invalid repository name", ErrTagRefused)
		}
	}
	conns := connections(c.Targets, current)
	modules, err := d.Modules.MatchRepositoryDelivery(ctx, c.Provider, c.Repository, c.RepositoryID, slices.Collect(maps.Keys(conns)))
	if err != nil {
		return tagged, fmt.Errorf("finding the modules of %s: %w", c.Repository, err)
	}
	var errs []error
	for _, m := range d.keepModules(ctx, modules, conns) {
		var err error
		if c.Provider == models.VCSProviderGit {
			err = d.publishObservedTag(ctx, m, c.Tag, c.Commit)
		} else {
			err = d.queueTag(ctx, &m, c.Tag)
		}
		switch {
		case errors.Is(err, ErrTagRefused), errors.Is(err, repository.ErrWorkItemParentGone):
			logger.Infof("Tag %s of %s: module %s: %v", c.Tag, c.Repository, m.Name, err)
		case errors.Is(err, repository.ErrWorkItemParentDeleting):
			tagged.Deleting = append(tagged.Deleting, m.Name+"/"+m.Provider)
			errs = append(errs, err)
			logger.Warnf("Tag %s of %s: module %s/%s (%s) gets no capture, and its version is not published: its organization is being deleted", c.Tag, c.Repository, m.Name, m.Provider, m.ID)
		case err != nil:
			logger.Errorf("Tag %s of %s: module %s: %v", c.Tag, c.Repository, m.Name, err)
			errs = append(errs, err)
		default:
			tagged.Queued++
		}
	}
	return tagged, errors.Join(errs...)
}

// KeepModules is KeepWorkspaces for registry modules.
func (d *Dispatcher) KeepModules(modules []models.Module, conns map[uuid.UUID]bool) []models.Module {
	return d.keepModules(context.Background(), modules, conns)
}

func (d *Dispatcher) keepModules(ctx context.Context, modules []models.Module, conns map[uuid.UUID]bool) []models.Module {
	kept := make([]models.Module, 0, len(modules))
	for i := range modules {
		m := &modules[i]
		if m.VCSConnectionID == nil || !conns[*m.VCSConnectionID] {
			continue
		}
		if _, err := d.Connections.OrganizationScope().WithContext(ctx).VCSConnection(*m.VCSConnectionID, m.OrganizationID); err != nil {
			logger.Warnf("VCS change: module %s does not resolve its VCS connection; skipping: %v", m.ID, err)
			continue
		}
		kept = append(kept, *m)
	}
	return kept
}

// PublishTag queues the publication of a module version from a Git tag (#938): a
// module_tag_snapshot work item clones the repository at the tag with the module's own connection,
// and the API publishes the version from the snapshot it uploads. Nothing is cloned here. A version
// that already exists is refused before any capture is queued, and a tag whose capture is already
// active queues nothing.
func (d *Dispatcher) PublishTag(ctx context.Context, moduleID uuid.UUID, tag, repository string) error {
	if gitargs.RepoFullNameRe.FindString(repository) == "" {
		return fmt.Errorf("%w: invalid repository name", ErrTagRefused)
	}
	// Every query follows ctx, so a request that ends stops waiting for a connection.
	module, err := d.Modules.WithContext(ctx).GetByID(moduleID)
	if err != nil {
		return fmt.Errorf("getting module %s: %w", moduleID, err)
	}
	if module.VCSConnectionID == nil || !strings.EqualFold(module.VCSRepository, repository) {
		return fmt.Errorf("%w: module %s does not publish the tags of %s", ErrTagRefused, module.Name, repository)
	}
	if _, err := d.Connections.OrganizationScope().WithContext(ctx).VCSConnection(*module.VCSConnectionID, module.OrganizationID); err != nil {
		return fmt.Errorf("checking the module's VCS connection: %w", err)
	}
	return d.queueTag(ctx, module, tag)
}

func (d *Dispatcher) queueTag(ctx context.Context, module *models.Module, tag string) error {
	if gitargs.RefNameRe.FindString(tag) == "" {
		return fmt.Errorf("%w: invalid tag name", ErrTagRefused)
	}
	if d.WorkItems == nil {
		return errors.New("tag publishing is not configured")
	}
	version := registry.ExtractVersionFromTag(tag)
	if err := registry.ValidateSemanticVersion(version); err != nil {
		return fmt.Errorf("%w: invalid version in tag %s: %w", ErrTagRefused, tag, err)
	}
	if d.ModuleVersions.WithContext(ctx).Exists(module.ID, registry.NormalizeVersion(version)) {
		return fmt.Errorf("%w: version %s already exists", ErrTagRefused, version)
	}
	item, created, err := d.WorkItems.RequestModuleTagSnapshot(ctx, module, tag)
	if err != nil {
		return fmt.Errorf("queueing the capture of tag %s: %w", tag, err)
	}
	if created {
		logger.Infof("Queued capture %s of module %s at tag %s", item.ID, module.Name, tag)
	} else {
		logger.Infof("Module %s already has capture %s of tag %s", module.Name, item.ID, tag)
	}
	return nil
}

// publishObservedTag queues a Generic Git tag for a module already scoped to the polled connection.
func (d *Dispatcher) publishObservedTag(ctx context.Context, module models.Module, tag, commit string) error {
	if registry.ValidateSemanticVersion(tag) != nil {
		return ErrTagRefused
	}
	if (len(commit) != 40 && len(commit) != 64) || !gitargs.CommitSHARe.MatchString(commit) {
		return errors.New("the Git tag names no commit")
	}
	if d.WorkItems == nil {
		return errors.New("tag publishing is not configured")
	}
	return d.WorkItems.RequestObservedModuleTagSnapshot(ctx, nil, &module, tag, commit)
}
