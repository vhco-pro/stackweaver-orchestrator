// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"context"
	"slices"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
)

// pollTags publishes the tags that were not there at the last poll, to the modules on the
// connection. The first list a target gets is only recorded. A tag deleted at the provider leaves
// the list.
func (p *Poller) pollTags(ctx context.Context, r *repo) error {
	list, err := r.provider.Tags(ctx, r.conn, r.owner, r.name, r.target.TagsETag)
	if err != nil {
		return err
	}
	if list.NotModified {
		return nil
	}
	known := make(map[string]bool, len(r.target.KnownTags))
	for _, tag := range r.target.KnownTags {
		known[tag] = true
	}
	tags, etag := make(models.TagNames, 0, len(list.Names)), list.ETag
	names := list.Names
	if r.conn.Provider == models.VCSProviderGit {
		names = slices.Clone(names)
		slices.Sort(names)
	}
	for _, tag := range names {
		if r.target.KnownTags != nil && !known[tag] {
			if _, err := p.dispatcher.Tag(ctx, vcsdispatch.TagChange{
				Targets: []vcsdispatch.Target{{Connection: *r.conn}}, Provider: r.conn.Provider, Repository: r.target.Repository, Tag: tag, Commit: list.Commits[tag],
				RepositoryID: repositoryID(r.target),
			}); err != nil {
				logger.Warnf("VCS poll of %s: publishing tag %s: %v", r.target.Repository, tag, err)
				etag = "" // listed again and still unknown, so the next poll repeats it
				continue
			}
		}
		tags = append(tags, tag)
	}
	return p.polls.SaveTags(ctx, r.target.ID, tags, etag)
}
