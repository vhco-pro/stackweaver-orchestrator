// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package audit implements core/audit's Recorder for the API, plus the helpers its handlers use to
// attribute an event to its request (RequestMeta) and to report a failed write (ReportWriteFailure).
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// standaloneDeadline bounds a plain Record or RecordAll: the pool wait and every statement.
const standaloneDeadline = 10 * time.Second

// TestHooks lets integration tests observe and disturb the recorder. Production never sets them.
type TestHooks struct {
	// OnInsert sees each event's chain scope just before its insert.
	OnInsert func(scope string)
	// BetweenInserts runs between two inserts of one batch, with the transaction's handle.
	BetweenInserts func(tx *gorm.DB)
	// BeforeCommit runs just before a standalone call commits, with the cancel of its context.
	BeforeCommit func(cancel context.CancelFunc)
}

var (
	hooksMu sync.Mutex
	hooks   TestHooks
)

func currentHooks() TestHooks {
	hooksMu.Lock()
	defer hooksMu.Unlock()
	return hooks
}

func setTestHooks(h TestHooks) (restore func()) {
	hooksMu.Lock()
	prev := hooks
	hooks = h
	hooksMu.Unlock()
	return func() {
		hooksMu.Lock()
		hooks = prev
		hooksMu.Unlock()
	}
}

// Recorder writes audit events through AuditLogRepository.Insert.
type Recorder struct {
	db   *gorm.DB
	tx   *gorm.DB
	inTx bool
	repo *repository.AuditLogRepository
}

var _ coreaudit.Recorder = (*Recorder)(nil)

// New returns a recorder whose plain calls open their own transactions on db.
func New(db *gorm.DB) *Recorder {
	return &Recorder{db: db, repo: repository.NewAuditLogRepository(db)}
}

// WithTx returns a recorder that writes inside the caller's open transaction tx.
func (r *Recorder) WithTx(tx *gorm.DB) coreaudit.Recorder {
	return &Recorder{db: r.db, tx: tx, inTx: true, repo: r.repo}
}

// Record stores one event; see RecordAll.
func (r *Recorder) Record(ctx context.Context, ev coreaudit.Event) error {
	return r.RecordAll(ctx, []coreaudit.Event{ev})
}

// RecordAll stores a batch, as core/audit's Recorder describes.
func (r *Recorder) RecordAll(ctx context.Context, events []coreaudit.Event) error {
	if r.inTx {
		if err := boundToTransaction(r.tx); err != nil {
			return err
		}
		if len(events) == 0 {
			return nil
		}
		rows, err := prepare(events)
		if err != nil {
			return err
		}
		return r.insert(ctx, r.tx, rows)
	}
	if len(events) == 0 {
		return nil
	}
	rows, err := prepare(events)
	if err != nil {
		return err
	}
	// A cancelled request still records an event for a change that already committed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), standaloneDeadline)
	defer cancel()
	tx := r.db.WithContext(ctx).Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if tx.Error != nil {
		return fmt.Errorf("beginning the audit transaction: %w", tx.Error)
	}
	if err := r.insert(ctx, tx, rows); err != nil {
		tx.Rollback()
		return err
	}
	if h := currentHooks(); h.BeforeCommit != nil {
		h.BeforeCommit(cancel)
	}
	if err := tx.Commit().Error; err != nil {
		// Every commit error is an unknown outcome: the batch may be stored. Callers never retry.
		return fmt.Errorf("%w: %w", coreaudit.ErrCommitUnknown, err)
	}
	return nil
}

// boundToTransaction refuses nil and pool handles: only a handle from Begin or Transaction carries a
// gorm.TxCommitter.
func boundToTransaction(tx *gorm.DB) error {
	if tx == nil || tx.Statement == nil {
		return coreaudit.ErrNoTransaction
	}
	if _, ok := tx.Statement.ConnPool.(gorm.TxCommitter); !ok {
		return coreaudit.ErrNoTransaction
	}
	return nil
}

type preparedRow struct {
	row   *models.AuditLog
	scope string
	key   int32
}

// prepare turns events into rows without any SQL, so an event that cannot be encoded fails before the
// transaction is touched.
func prepare(events []coreaudit.Event) ([]*preparedRow, error) {
	out := make([]*preparedRow, 0, len(events))
	for _, ev := range events {
		if ev.Category == "" {
			return nil, fmt.Errorf("audit event %s has no category", ev.Action)
		}
		details, err := encodeJSON(ev.Details)
		if err != nil {
			return nil, fmt.Errorf("encoding the details of audit event %s: %w", ev.Action, err)
		}
		initiator, err := encodeJSON(ev.Initiator)
		if err != nil {
			return nil, fmt.Errorf("encoding the initiator of audit event %s: %w", ev.Action, err)
		}
		phase := ev.Phase
		if phase == "" {
			phase = coreaudit.PhaseEvent
		}
		at := ev.At
		if at.IsZero() {
			at = time.Now()
		}
		m := ev.Meta
		userID := ev.Meta.UserID
		out = append(out, &preparedRow{scope: coreaudit.ChainScope(ev.OrganizationID), row: &models.AuditLog{
			UserID: userID, OrganizationID: ev.OrganizationID, ProjectID: ev.ProjectID, WorkspaceID: ev.WorkspaceID,
			Action: ev.Action, ResourceType: ev.ResourceType, ResourceID: ev.ResourceID, Details: details,
			IPAddress: m.IPAddress, UserAgent: m.UserAgent, CreatedAt: at, Phase: phase, InvocationID: ev.InvocationID,
			Category: ev.Category, ActorType: m.ActorType, ActorDisplay: m.ActorDisplay, TokenID: m.TokenID,
			TokenKind: m.TokenKind, AuthMethod: m.AuthMethod, Initiator: initiator, Route: m.Route,
			ResourceRef: ev.ResourceRef, StatusCode: ev.StatusCode, Reason: ev.Reason,
		}})
	}
	return out, nil
}

// encodeJSON checks that v encodes and returns it as the stored map, nil staying nil (SQL NULL).
func encodeJSON(v map[string]any) (models.AuditDetails, error) {
	if v == nil {
		return nil, nil //nolint:nilnil // a nil map is stored as SQL NULL
	}
	if _, err := json.Marshal(v); err != nil {
		return nil, err
	}
	return models.AuditDetails(v), nil
}

// insert reads the isolation level and each scope's chain lock key in one query, refuses anything but
// READ COMMITTED, and inserts in ascending key order, then scope, keeping caller order within a scope,
// so any two transactions take the chain locks in the same order.
func (r *Recorder) insert(ctx context.Context, tx *gorm.DB, rows []*preparedRow) error {
	scopes := make([]string, 0, len(rows))
	seen := map[string]bool{}
	for _, p := range rows {
		if !seen[p.scope] {
			seen[p.scope] = true
			scopes = append(scopes, p.scope)
		}
	}
	var keys []struct {
		Iso   string
		Scope string
		Key   int32
	}
	if err := tx.WithContext(ctx).Raw(`SELECT current_setting('transaction_isolation') AS iso, s.scope, hashtext(s.scope) AS key
		FROM unnest(?::text[]) AS s(scope)`, pgTextArray(scopes)).Scan(&keys).Error; err != nil {
		return fmt.Errorf("reading the audit chain lock keys: %w", err)
	}
	if len(keys) == 0 {
		return errors.New("reading the audit chain lock keys: no rows")
	}
	if keys[0].Iso != "read committed" {
		return fmt.Errorf("%w (the transaction runs at %s)", coreaudit.ErrIsolation, keys[0].Iso)
	}
	byScope := map[string]int32{}
	for _, k := range keys {
		byScope[k.Scope] = k.Key
	}
	for _, p := range rows {
		p.key = byScope[p.scope]
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].key != rows[j].key {
			return rows[i].key < rows[j].key
		}
		return rows[i].scope < rows[j].scope
	})
	if err := tx.WithContext(ctx).Exec(`SET LOCAL lock_timeout = '5s'`).Error; err != nil {
		return fmt.Errorf("setting the audit lock timeout: %w", err)
	}
	h := currentHooks()
	for i, p := range rows {
		if i > 0 && h.BetweenInserts != nil {
			h.BetweenInserts(tx)
		}
		if h.OnInsert != nil {
			h.OnInsert(p.scope)
		}
		if err := r.repo.Insert(ctx, tx, p.row); err != nil {
			return err
		}
	}
	return nil
}

// pgTextArray renders chain scopes, which hold only letters, digits, colons and dashes, as a
// PostgreSQL text[] literal.
func pgTextArray(v []string) string {
	quoted := make([]string, len(v))
	for i, s := range v {
		quoted[i] = `"` + s + `"`
	}
	return "{" + strings.Join(quoted, ",") + "}"
}
