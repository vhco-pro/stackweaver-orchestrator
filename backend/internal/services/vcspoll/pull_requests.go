// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// pollPullRequests plans changed heads and bases, and cancels pending runs for closed pull
// requests. The first list a target gets is only recorded. A dispatch error leaves
// the revision eligible for retry and still lets the poll read tags.
func (p *Poller) pollPullRequests(ctx context.Context, r *repo) (pollErr, dispatchErr error) {
	known := r.target.PullHeads
	list, err := r.provider.OpenPullRequests(ctx, r.conn, r.owner, r.name, r.target.PullsETag)
	if err != nil {
		return err, nil
	}
	if list.NotModified {
		return nil, nil
	}
	heads, etag := models.PullHeads{}, list.ETag
	if known == nil {
		for _, pr := range list.PullRequests {
			heads[pr.Number] = models.PullHeadRevision(pr.HeadCommit, pr.BaseBranch)
		}
		_, err := p.polls.SavePullHeads(ctx, r.target.ID, nil, heads, etag)
		return err, nil
	}

	// A head that a webhook recorded since the target was claimed may be newer than the list.
	current, err := p.polls.PullHeads(ctx, r.target.ID)
	if err != nil {
		return err, nil
	}
	if current == nil {
		return nil, nil
	}
	var dispatchErrors []error
	if list.Truncated {
		// A pull request the list left out may still be open.
		maps.Copy(heads, current)
	}
	for _, number := range list.OpenWithoutHead {
		if revision, ok := current[number]; ok {
			heads[number] = revision
		}
	}
	tracked := map[string]bool{} // by base branch
	for _, pr := range list.PullRequests {
		previous := known[pr.Number]
		revision := models.PullHeadRevision(pr.HeadCommit, pr.BaseBranch)
		heads[pr.Number] = revision
		if latest := current[pr.Number]; latest != previous {
			if latest == "" {
				delete(heads, pr.Number)
			} else {
				heads[pr.Number] = latest
			}
			etag = ""
			continue
		}
		if previous == revision {
			continue
		}
		// A checkpoint written before base branches were recorded establishes the head.
		// Learn its base from this list without replaying the baseline.
		if previous != pr.HeadCommit {
			_, previousBase, haveBase := strings.Cut(previous, ":")
			retargeted := previous != models.ClosedPullHead && haveBase && previousBase != pr.BaseBranch
			if _, looked := tracked[pr.BaseBranch]; !looked {
				if tracked[pr.BaseBranch], err = p.tracksBranch(ctx, r, pr.BaseBranch); err != nil {
					return err, errors.Join(dispatchErrors...)
				}
			}
			if tracked[pr.BaseBranch] || retargeted {
				if err := p.dispatchPullRequest(ctx, r, pr, previous, retargeted); err != nil {
					dispatchErrors = append(dispatchErrors, fmt.Errorf("dispatching pull request #%d: %w", pr.Number, err))
					// Left as it was, and listed again, so the next poll repeats it.
					etag = ""
					delete(heads, pr.Number)
					if head, ok := known[pr.Number]; ok {
						heads[pr.Number] = head
					}
					continue
				}
			}
		}
		saved, err := p.polls.SavePullHead(ctx, r.target.ID, pr.Number, previous, revision)
		if err != nil {
			return err, errors.Join(dispatchErrors...)
		}
		if saved {
			current[pr.Number] = revision
		} else {
			// The final compare will protect a revision that overtook this poll.
			etag = ""
			if previous == "" {
				delete(heads, pr.Number)
			} else {
				heads[pr.Number] = previous
			}
		}
	}
	if !list.Truncated {
		for number, revision := range current {
			if _, listed := heads[number]; listed {
				continue
			}
			if revision != known[number] {
				heads[number], etag = revision, ""
				continue
			}
			// A page boundary can shift while the provider builds the list. Confirm
			// the close unless a webhook already did. In either case, check for
			// plans a delayed delivery may have queued after the close.
			if revision != models.ClosedPullHead {
				closed, err := r.provider.PullRequestClosed(ctx, r.conn, r.owner, r.name, number)
				if err != nil {
					logger.Warnf("VCS poll of %s: confirming closure of pull request #%d: %v", r.target.Repository, number, err)
				}
				if err != nil || !closed {
					heads[number], etag = revision, ""
					continue
				}
			}
			latest, err := p.polls.PullHeads(ctx, r.target.ID)
			if err != nil {
				return err, errors.Join(dispatchErrors...)
			}
			if latest[number] != revision {
				continue
			}
			if err := p.dispatcher.CancelPullRequestPlans(ctx, vcsdispatch.PullRequestChange{
				Targets: []vcsdispatch.Target{{Connection: *r.conn}}, Provider: r.conn.Provider,
				Repository: r.target.Repository, RepositoryID: repositoryID(r.target), Number: number, Source: models.VCSChangeSourcePoll,
				CloseAlreadyRecorded: revision == models.ClosedPullHead,
			}); err != nil {
				dispatchErrors = append(dispatchErrors, fmt.Errorf("closing pull request #%d: %w", number, err))
				heads[number], etag = revision, ""
			}
		}
	}
	// Publish the list ETag and remove closed heads only if the stored map still matches.
	_, err = p.polls.SavePullHeads(ctx, r.target.ID, current, heads, etag)
	return err, errors.Join(dispatchErrors...)
}

// tracksBranch reports whether a workspace on the connection plans the pull requests into the branch.
func (p *Poller) tracksBranch(ctx context.Context, r *repo, branch string) (bool, error) {
	workspaces, err := p.dispatcher.Workspaces.MatchRepositoryDelivery(ctx, r.conn.Provider, r.target.Repository,
		repositoryID(r.target), branch, []uuid.UUID{r.conn.ID}, branch == r.target.DefaultBranch, true)
	if err != nil {
		return false, err
	}
	return len(p.dispatcher.KeepWorkspacesWithContext(ctx, workspaces, map[uuid.UUID]bool{r.conn.ID: true})) > 0, nil
}

func (p *Poller) dispatchPullRequest(ctx context.Context, r *repo, pr vcs.PullRequest, previous string, retargeted bool) error {
	// The files start from the merge base, which is what a pull request changes even when its base
	// branch has moved on.
	var files vcsdispatch.Files
	change, err := r.provider.ChangedFiles(ctx, r.conn, r.owner, r.name, pr.BaseCommit, pr.HeadCommit)
	switch {
	case errors.Is(err, vcs.ErrHeld):
		return err
	case err != nil:
		logger.Warnf("VCS poll of %s: the files of pull request #%d: %v; every workspace counts as affected", r.target.Repository, pr.Number, err)
	default:
		files = vcsdispatch.Files{Paths: change.Files, Complete: !change.Truncated}
	}
	// A delivery can overtake the poll while it reads the files. Check again
	// before dispatching, including before a retarget can cancel other runs.
	latest, err := p.polls.PullHeads(ctx, r.target.ID)
	if err != nil || latest[pr.Number] != previous {
		return err
	}
	_, _, err = p.dispatcher.PullRequest(ctx, vcsdispatch.PullRequestChange{
		Targets: []vcsdispatch.Target{{Connection: *r.conn}}, Provider: r.conn.Provider, Repository: r.target.Repository,
		RepositoryID: repositoryID(r.target),
		BaseBranch:   pr.BaseBranch, DefaultBranch: r.target.DefaultBranch, HeadBranch: pr.HeadBranch, HeadCommit: pr.HeadCommit,
		Number: pr.Number, FetchRef: pr.FetchRef, Author: pr.Author,
		CancelPreviousBase: retargeted,
		Files:              func(context.Context) vcsdispatch.Files { return files },
		Source:             models.VCSChangeSourcePoll,
	})
	return err
}
