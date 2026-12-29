// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// providerOf returns the capability T of the connection's provider, and the owner and the name of the
// repository it is asked about.
func providerOf[T any](d *Dispatcher, conn *models.VCSConnection, repository string) (capability T, owner, repo string, err error) {
	if d.Providers == nil {
		return capability, "", "", errors.New("no VCS provider is configured")
	}
	provider, err := d.Providers.GetProvider(conn)
	if err != nil {
		return capability, "", "", err
	}
	capability, ok := provider.(T)
	if !ok {
		return capability, "", "", fmt.Errorf("%s cannot answer this about a repository", conn.Provider)
	}
	owner, repo, found := strings.Cut(repository, "/")
	if !found || owner == "" || repo == "" {
		return capability, "", "", fmt.Errorf("the repository %q is not named as owner/name", repository)
	}
	return capability, owner, repo, nil
}

// compare asks the connection's provider what changed from base to head.
func (d *Dispatcher) compare(ctx context.Context, conn models.VCSConnection, repo, base, head string) (*vcs.Comparison, error) {
	poller, owner, name, err := providerOf[vcs.RepositoryPoller](d, &conn, repo)
	if err != nil {
		return nil, err
	}
	return poller.ChangedFiles(ctx, &conn, owner, name, base, head)
}

// headOf returns the commit a branch is at, through conn.
func (d *Dispatcher) headOf(ctx context.Context, conn *models.VCSConnection, repo, branch string) (string, error) {
	comparer, owner, name, err := providerOf[vcs.BranchComparer](d, conn, repo)
	if err != nil {
		return "", err
	}
	return comparer.BranchHead(ctx, conn, owner, name, branch)
}

// boundConnection is WorkspaceConnection bound to ctx.
func (d *Dispatcher) boundConnection(ctx context.Context, ws *models.Workspace) (*models.VCSConnection, error) {
	if ws.VCSConnectionID == nil {
		return nil, errors.New("the workspace has no VCS connection")
	}
	conn, err := d.Connections.OrganizationScope().WithContext(ctx).VCSConnectionForProject(*ws.VCSConnectionID, ws.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("reading the VCS connection: %w", err)
	}
	return conn, nil
}

func (d *Dispatcher) checkedWorkspacePath(ctx context.Context, conn *models.VCSConnection, ws *models.Workspace, fallback string) (string, error) {
	return d.Providers.CheckRepositoryIdentity(ctx, d.Workspaces.DB(), conn, &models.Workspace{}, ws.ID, vcs.RepositoryBinding{
		ID: ws.VCSRepositoryID, ConfiguredName: cmp.Or(ws.VCSRepository, fallback), CurrentName: ws.VCSRepositoryCurrent,
	})
}

// workspaceHead returns the commit the workspace's branch is at.
func (d *Dispatcher) workspaceHead(ctx context.Context, ws *models.Workspace) (string, error) {
	if d.BranchHead != nil {
		return d.BranchHead(ctx, ws)
	}
	conn, err := d.boundConnection(ctx, ws)
	if err != nil {
		return "", err
	}
	repo, err := d.checkedWorkspacePath(ctx, conn, ws, "")
	if err != nil {
		return "", err
	}
	return d.headOf(ctx, conn, repo, ws.VCSBranch)
}

// playbookAt reports whether the playbook's branch is known to be at the commit.
func (d *Dispatcher) playbookAt(ctx context.Context, pb *models.AnsiblePlaybook, commit string) bool {
	ctx, cancel := context.WithTimeout(ctx, defaultSyncTimeout)
	defer cancel()
	read := d.PlaybookHead
	if read == nil {
		read = func(ctx context.Context, pb *models.AnsiblePlaybook) (string, error) {
			conn, err := d.Connections.OrganizationScope().WithContext(ctx).VCSConnectionForProject(*pb.VCSConnectionID, pb.ProjectID)
			if err != nil {
				return "", fmt.Errorf("reading the VCS connection: %w", err)
			}
			repo := pb.VCSRepository
			if pb.VCSRepositoryID != nil && *pb.VCSRepositoryID != "" {
				repo, err = d.Providers.CheckRepositoryIdentity(ctx, d.Workspaces.DB(), conn, &models.AnsiblePlaybook{}, pb.ID, vcs.RepositoryBinding{
					ID: pb.VCSRepositoryID, ConfiguredName: pb.VCSRepository, CurrentName: pb.VCSRepositoryCurrent,
				})
				if err != nil {
					return "", err
				}
			}
			return d.headOf(ctx, conn, repo, pb.VCSBranch)
		}
	}
	head, err := read(ctx, pb)
	if err != nil {
		logger.Warnf("Push launch: reading the head of the branch of playbook %s: %v", pb.ID, err)
	}
	return err == nil && head == commit
}

// readFiles lists the paths a push changed on its branch, read from the repository through the workspace's
// connection. A list that cannot be read, or a branch that is new, is incomplete, so every path counts as
// changed.
func (d *Dispatcher) readFiles(ctx context.Context, ws *models.Workspace, c *PushChange) Files {
	if c.PreviousCommit == "" || isZeroCommit(c.PreviousCommit) {
		return Files{}
	}
	list := d.ChangedPaths
	if list == nil {
		list = func(ctx context.Context, ws *models.Workspace, update vcs.BranchUpdate) ([]string, error) {
			conn, err := d.boundConnection(ctx, ws)
			if err != nil {
				return nil, err
			}
			repo, err := d.checkedWorkspacePath(ctx, conn, ws, "")
			if err != nil {
				return nil, err
			}
			lister, owner, name, err := providerOf[vcs.ChangedPathLister](d, conn, repo)
			if err != nil {
				return nil, err
			}
			return lister.ChangedPaths(ctx, conn, owner, name, update.OldCommit, update.Commit)
		}
	}
	ctx, cancel := d.captureTime(ctx)
	defer cancel()
	paths, err := list(ctx, ws, vcs.BranchUpdate{Branch: c.Branch, OldCommit: c.PreviousCommit, Commit: c.Commit})
	if err != nil {
		logger.Warnf("Push to %s@%s: every path counts as changed for workspace %s: %v", c.Repository, c.Branch, ws.ID, err)
		return Files{}
	}
	return Files{Paths: paths, Complete: true}
}
