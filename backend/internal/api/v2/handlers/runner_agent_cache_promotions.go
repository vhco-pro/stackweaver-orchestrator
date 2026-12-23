// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// Cache promotion (#933, D7): what a successful job reports installing beyond its descriptor is
// handed to the runner that ran it, whose populator fetches each entry again from its source,
// verifies it and uploads it, or drops it. Nothing a job reports is stored as content.

// maxManifestEntries bounds what one job may report.
const maxManifestEntries = 200

// promotionsPerHeartbeat bounds how many promotions one heartbeat hands out.
const promotionsPerHeartbeat = 20

// promotionTTL is how long a promotion waits for its runner before it is no longer handed out.
const promotionTTL = 24 * time.Hour

// recordCachePromotions stores the manifest of a successful job as pending promotions for the
// runner that ran it, leaving out what the organization's cache already holds.
func (h *RunnerAgentHandler) recordCachePromotions(c *gin.Context, kind models.JobType, jobID string, org uuid.UUID, pool *uuid.UUID, m *runnercontract.CacheManifest) error {
	runner, ok := callingRunner(c)
	if !ok || m == nil || len(m.Entries) == 0 {
		return nil
	}
	entries := m.Entries
	if len(entries) > maxManifestEntries {
		entries = entries[:maxManifestEntries]
	}
	for _, e := range entries {
		if !e.Kind.Valid() || e.Name == "" || len(e.Name) > 500 || !e.ValidVersion() || len(e.Version) > 200 || len(e.Platform) > 50 {
			continue
		}
		var cached int64
		q := h.db.Model(&models.CacheEntry{}).Where("organization_id = ? AND kind = ? AND name = ?", org, e.Kind, e.Name)
		if e.Kind == runnercontract.CacheKindRole {
			q = q.Where("version LIKE ?", escapeLike(e.Version)+"@%")
		} else {
			q = q.Where("version = ? AND platform = ?", e.Version, e.Platform)
		}
		if err := q.Count(&cached).Error; err != nil {
			return err
		}
		if cached > 0 {
			continue
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		var doc models.JSONB
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		p := &models.CachePromotion{
			OrganizationID: org, AgentPoolID: pool, RunnerID: runner.ID, JobKind: string(kind), JobID: jobID,
			Entry: doc, Status: models.CachePromotionPending,
		}
		if err := h.db.Create(p).Error; err != nil {
			return err
		}
	}
	return nil
}

// pendingPromotions are the promotions waiting for runner, oldest first.
func (h *RunnerAgentHandler) pendingPromotions(runner *models.Runner) []runnercontract.CachePromotion {
	var rows []models.CachePromotion
	err := h.db.Where("runner_id = ? AND status = ? AND created_at > ?", runner.ID, models.CachePromotionPending, time.Now().Add(-promotionTTL)).
		Order("created_at").Limit(promotionsPerHeartbeat).Find(&rows).Error
	if err != nil || len(rows) == 0 {
		return nil
	}
	out := make([]runnercontract.CachePromotion, 0, len(rows))
	for _, r := range rows {
		var e runnercontract.CacheEntry
		raw, err := json.Marshal(r.Entry)
		if err != nil || json.Unmarshal(raw, &e) != nil {
			continue
		}
		out = append(out, runnercontract.CachePromotion{ID: r.ID.String(), OrganizationID: r.OrganizationID.String(), JobID: r.JobID, Entry: e})
	}
	return out
}

// settlePromotion marks the promotion the calling runner uploaded an entry under as promoted, when
// it is that runner's and the organization's.
func (h *RunnerAgentHandler) settlePromotion(c *gin.Context, org uuid.UUID) {
	raw := c.Query("promotion")
	if raw == "" {
		return
	}
	runner, ok := callingRunner(c)
	id, err := uuid.Parse(raw)
	if !ok || err != nil {
		return
	}
	h.db.Model(&models.CachePromotion{}).
		Where("id = ? AND runner_id = ? AND organization_id = ? AND status = ?", id, runner.ID, org, models.CachePromotionPending).
		Updates(map[string]any{"status": models.CachePromotionPromoted, "updated_at": time.Now()})
}

// DropCachePromotionRequest is the body of POST /runner/cache/promotions/:id/drop.
type DropCachePromotionRequest struct {
	Reason string `json:"reason"`
	// Poisoned says the source's artifact differed from what the job reported or from the
	// source's own published digest: an attempted poisoning.
	Poisoned bool `json:"poisoned"`
}

// dropTimeout bounds the drop's database stages: the lookup, the transaction and the recording.
var dropTimeout = 10 * time.Second

// jobEventTimeout bounds the best-effort job event written after a poisoned drop commits.
const jobEventTimeout = 5 * time.Second

// dropCheckpoint, when set by a handler test, runs after each drop stage before the handler looks at
// the stage's result: "lookup", "begin", "update", "reread", "record" and "commit"; and before each
// of the first five stages starts, as the stage's name with ":start" appended.
var dropCheckpoint func(ctx context.Context, stage string)

// errRefusalNotRecorded is the 503 a drop answers when its refusal could not be recorded.
const refusalNotRecorded = "the refusal could not be recorded"

// DropCachePromotion settles a promotion the populator could not verify. A poisoned drop that changes
// the promotion records `cache.poisoning_refused` in the same transaction and fails closed: when the
// refusal cannot be recorded, or the 10-second deadline passes before the commit, nothing changes and
// the route answers 503. After the commit, a refusal of an Ansible job also leaves a best-effort event
// on the job.
//
// POST /api/v2/runner/cache/promotions/:id/drop
func (h *RunnerAgentHandler) DropCachePromotion(c *gin.Context) {
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Cache promotion not found")
		return
	}
	var req DropCachePromotionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if len(req.Reason) > 4000 {
		req.Reason = req.Reason[:4000]
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), dropTimeout)
	defer cancel()
	checkpoint := func(stage string) {
		if dropCheckpoint != nil {
			dropCheckpoint(ctx, stage)
		}
	}
	// expired answers 503 when the deadline has passed at a stage before the commit.
	expired := func(stage string, tx *gorm.DB, stageErr error) bool {
		if ctx.Err() == nil {
			return false
		}
		if tx != nil {
			tx.Rollback()
		}
		cause := stageErr
		if cause == nil {
			cause = ctx.Err()
		}
		audit.ReportWriteFailure(ctx, "cache.poisoning_refused ("+stage+")", cause)
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", refusalNotRecorded)
		return true
	}
	db := h.db.WithContext(ctx)

	var p models.CachePromotion
	checkpoint("lookup:start")
	err = db.First(&p, "id = ?", id).Error
	checkpoint("lookup")
	if expired("lookup", nil, err) {
		return
	}
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Cache promotion not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	if p.RunnerID != runner.ID {
		writeRunnerForbidden(c, "the promotion belongs to another launcher")
		return
	}

	checkpoint("begin:start")
	tx := db.Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
	checkpoint("begin")
	if expired("begin", tx, tx.Error) {
		return
	}
	if tx.Error != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	checkpoint("update:start")
	res := tx.Model(&models.CachePromotion{}).Where("id = ? AND status = ?", id, models.CachePromotionPending).
		Updates(map[string]any{"status": models.CachePromotionDropped, "reason": req.Reason, "poisoned": req.Poisoned, "updated_at": time.Now()})
	checkpoint("update")
	if expired("update", tx, res.Error) {
		return
	}
	if res.Error != nil {
		tx.Rollback()
		// The rollback can itself outlast the deadline; the answer after it is checked again.
		checkpoint("rollback")
		if expired("rollback", nil, res.Error) {
			return
		}
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if res.RowsAffected == 0 {
		// Another drop, an upload or an earlier attempt of this request settled it first.
		var current models.CachePromotion
		checkpoint("reread:start")
		err := tx.First(&current, "id = ?", id).Error
		checkpoint("reread")
		if expired("reread", tx, err) {
			return
		}
		tx.Rollback()
		checkpoint("rollback")
		if expired("rollback", nil, err) {
			return
		}
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Cache promotion not found")
		case err != nil:
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		default:
			c.JSON(http.StatusOK, map[string]string{"status": current.Status})
		}
		return
	}
	if req.Poisoned {
		checkpoint("record:start")
		err := h.auditRecorder().WithTx(tx).Record(ctx, h.refusalEvent(c, runner, &p))
		if err != nil {
			checkpoint("record")
			if expired("record", tx, err) {
				return
			}
			tx.Rollback()
			audit.ReportWriteFailure(c.Request.Context(), "cache.poisoning_refused", err)
			jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", refusalNotRecorded)
			return
		}
		checkpoint("record")
		if expired("record", tx, nil) {
			return
		}
	} else if expired("update", tx, nil) {
		return
	}
	err = tx.Commit().Error
	checkpoint("commit")
	if err != nil {
		// Every commit error is an unknown outcome: the drop and its refusal may be stored.
		audit.ReportWriteFailure(c.Request.Context(), "cache.poisoning_refused (commit)", err)
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", refusalNotRecorded)
		return
	}
	if req.Poisoned {
		h.recordRefusalOnJob(c.Request.Context(), &p, req.Reason)
	}
	c.JSON(http.StatusOK, map[string]string{"status": models.CachePromotionDropped})
}

// auditRecorder returns the recorder the drop writes its refusal with.
func (h *RunnerAgentHandler) auditRecorder() coreaudit.Recorder {
	if h.recorder != nil {
		return h.recorder
	}
	return audit.New(h.db)
}

// refusalEvent is the cache refusal's audit event (D2): the launcher as the actor, its verified token,
// the reason code only and the entry's identity, never the launcher's text.
func (h *RunnerAgentHandler) refusalEvent(c *gin.Context, runner *models.Runner, p *models.CachePromotion) coreaudit.Event {
	name, _ := p.Entry["name"].(string)
	version, _ := p.Entry["version"].(string)
	kind, _ := p.Entry["kind"].(string)
	meta := audit.RequestMeta(c)
	launcher, runnerAuth, tokenKind, display := "launcher", "runner", "runner", runner.Name
	meta.ActorType, meta.AuthMethod, meta.TokenKind, meta.ActorDisplay = &launcher, &runnerAuth, &tokenKind, &display
	meta.UserID, meta.TokenID = nil, nil
	if v, ok := c.Get("api_key_id"); ok {
		if tokenID, ok := v.(uuid.UUID); ok {
			meta.TokenID = &tokenID
		}
	}
	var poolID *string
	if p.AgentPoolID != nil {
		s := p.AgentPoolID.String()
		poolID = &s
	}
	reason := "cache_poisoned"
	org := p.OrganizationID
	return coreaudit.Event{
		Action: "cache.poisoning_refused", ResourceType: "agent_pool", Category: coreaudit.CategorySystem,
		OrganizationID: &org, ResourceID: poolID, Reason: &reason, Meta: meta,
		Details: map[string]any{"job_kind": p.JobKind, "job_id": p.JobID, "kind": kind, "name": name, "version": version, "runner_id": p.RunnerID.String()},
	}
}

// recordRefusalOnJob leaves the refusal on an Ansible job's events, best effort, once the drop has
// committed: within 5 seconds, because the job's event counter waits on the job's advisory lock, and
// never retried.
func (h *RunnerAgentHandler) recordRefusalOnJob(reqCtx context.Context, p *models.CachePromotion, reason string) {
	if p.JobKind != string(models.JobTypeAnsibleJob) || h.ansibleJobRepo == nil {
		return
	}
	jobID, err := uuid.Parse(p.JobID)
	if err != nil {
		return
	}
	name, _ := p.Entry["name"].(string)
	version, _ := p.Entry["version"].(string)
	kind, _ := p.Entry["kind"].(string)
	text := "The verified cache refused " + kind + " " + name + " " + version + ": " + reason + "\n"
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), jobEventTimeout)
	defer cancel()
	ev := &models.AnsibleJobEvent{JobID: jobID, Event: "cache_entry_dropped", Task: "Cache entry refused", Stderr: text, Failed: true}
	if err := h.ansibleJobRepo.WithContext(ctx).CreateEventNextCounter(ev); err != nil {
		logger.Warnf("Recording the refused cache entry on job %s: %v", p.JobID, err)
	}
}
