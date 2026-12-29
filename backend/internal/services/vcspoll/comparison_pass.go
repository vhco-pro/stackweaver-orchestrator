// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"context"
	"errors"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/progress"
	"gorm.io/gorm"
)

const (
	comparisonEffectsPerOrg  = 25
	comparisonEffectsPerTick = 200
	comparisonEffectTime     = 5 * time.Second
)

// comparisonPass runs independently of target claims and does no network reads. An interrupted
// pass leaves each committed effect in place and the unseen effects owed for a later tick.
func (p *Poller) comparisonPass(ctx context.Context) error {
	r := p.polls.Comparisons()
	due, err := r.Due(ctx, p.now())
	if err != nil {
		return err
	}
	var errs []error
	for i := range due {
		errs = append(errs, r.DecideDue(ctx, &due[i], p.now()))
		progress.Report(ctx)
	}
	errs = append(errs, p.finishComparisons(ctx))
	errs = append(errs, p.comparisonEffects(ctx))
	errs = append(errs, p.finishComparisons(ctx))
	return errors.Join(errs...)
}

func (p *Poller) finishComparisons(ctx context.Context) error {
	r := p.polls.Comparisons()
	rows, err := r.Ready(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for i := range rows {
		errs = append(errs, r.Finish(ctx, &rows[i], p.now(), vcsdispatch.RecordComparisonEvent))
		progress.Report(ctx)
	}
	return errors.Join(errs...)
}

func (p *Poller) comparisonEffects(ctx context.Context) error {
	p.comparisonMu.Lock()
	defer p.comparisonMu.Unlock()
	ctx, stop := context.WithTimeout(ctx, comparisonEffectTime)
	defer stop()
	r := p.polls.Comparisons()
	orgs, err := r.OwedOrganizations(ctx)
	if err != nil || len(orgs) == 0 {
		return err
	}
	start := 0
	for i, org := range orgs {
		if org.String() > p.lastComparisonOrg.String() {
			start = i
			break
		}
	}
	left := comparisonEffectsPerTick
	for offset := range orgs {
		if left == 0 || ctx.Err() != nil {
			break
		}
		org := orgs[(start+offset)%len(orgs)]
		effects, err := r.OwedEffects(ctx, org, min(left, comparisonEffectsPerOrg))
		if err != nil {
			return err
		}
		p.lastComparisonOrg = org
		remaining := comparisonEffectsPerOrg
		for i := range effects {
			if ctx.Err() != nil || left == 0 || remaining == 0 {
				break
			}
			left--
			remaining--
			e := &effects[i]
			if err := r.DispatchEffect(ctx, func(tx *gorm.DB) error {
				return p.dispatcher.DispatchComparisonEffect(ctx, tx, e, p.now())
			}); err != nil && ctx.Err() == nil && left > 0 && remaining > 0 {
				left--
				remaining--
				logger.Warnf("Queueing comparison %s's %s %s: work could not be queued", e.ComparisonID, e.ResourceType, e.ResourceID)
				if err := r.RecordEffectFailure(ctx, e, p.now()); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
