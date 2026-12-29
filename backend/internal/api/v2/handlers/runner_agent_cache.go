// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/cachejanitor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/urlredact"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The per-organization cache (#933, D7), divided by agent pool (#1462): verified public content a
// launcher's populator uploads and jobs read. Organizations and pools never share a prefix, a job
// token reads only the entries of its job's pool, and no job token writes any.

// MaxCacheEntryBytes bounds one uploaded entry. A provider package or a tofu release is tens of
// megabytes; a gigabyte is far above anything legitimate and still bounds a runaway upload.
const MaxCacheEntryBytes int64 = 1 << 30

var cacheSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// cacheKey validates the kind and digest a cache route names, answering the request when they are
// not valid.
func cacheKey(c *gin.Context, kind, sum string) bool {
	if !runnercontract.CacheKind(kind).Valid() {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "no such cache kind")
		return false
	}
	if !cacheSHA256.MatchString(sum) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "a cache entry is addressed by its lowercase hex sha256")
		return false
	}
	return true
}

// poolCache selects the entries of one pool's part of an organization's cache. Without a pool it
// selects none: an entry that names no pool predates the division and is never offered or served.
func poolCache(db *gorm.DB, org uuid.UUID, pool *uuid.UUID) *gorm.DB {
	if pool == nil {
		return db.Where("FALSE")
	}
	return db.Where("organization_id = ? AND agent_pool_id = ?", org, *pool)
}

// getJobCacheBlob serves one entry of the job's pool's cache to its job, as the blob
// GET /runner/jobs/:id/blob/cache/:kind/:sha256. An entry the pool does not hold is refused (403)
// whether or not another pool or organization holds it, so a job learns nothing of another cache.
func (h *RunnerAgentHandler) getJobCacheBlob(c *gin.Context, rest string) {
	kind, sum, ok := strings.Cut(rest, "/")
	if !ok || strings.Contains(sum, "/") {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "No such blob")
		return
	}
	if !cacheKey(c, kind, sum) {
		return
	}
	org, pool, lockJob := h.jobCacheScope(c)
	if lockJob == nil {
		return
	}
	var entry models.CacheEntry
	err := poolCache(h.db, org, pool).Where("kind = ? AND sha256 = ?", kind, sum).First(&entry).Error
	// Close the transaction before sending a refusal or opening the object. The commit admits
	// the download, and a stream admitted before cancellation may finish.
	held := holdResponse(c)
	authorized := h.finalizeHandout(c, org, lockJob, nil)
	held.release()
	if !authorized {
		return
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeRunnerForbidden(c, "the job's agent pool holds no such cache entry")
		return
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	h.serveCacheEntry(c, &entry)
}

// jobCacheScope authorizes the caller for the job its route names and returns the job's
// organization, pool and final authorization check. A nil check means the request was refused.
func (h *RunnerAgentHandler) jobCacheScope(c *gin.Context) (uuid.UUID, *uuid.UUID, func(*gorm.DB) bool) {
	id := c.Param("id")
	kind := models.JobTypeTofuRun
	if p, isJob := callingJob(c); isJob {
		kind = p.Kind
	} else if isWorkItem(id) {
		kind = models.JobTypeWorkItem
	} else if _, err := uuid.Parse(id); err == nil {
		kind = models.JobTypeAnsibleJob
	}
	switch kind {
	case models.JobTypeWorkItem:
		item, ok := h.loadWorkItem(c, id)
		if !ok || !h.authorizeRunnerForWorkItem(c, item, true) {
			return uuid.Nil, nil, nil
		}
		return item.OrganizationID, item.AgentPoolID, func(tx *gorm.DB) bool {
			if err := ansible.LockWorkItemInventory(tx, item.ID); err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return false
			}
			return lockHeldWorkItem(c, tx, item)
		}
	case models.JobTypeAnsibleJob:
		jobID, err := uuid.Parse(id)
		if err != nil || h.ansibleJobRepo == nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Job not found")
			return uuid.Nil, nil, nil
		}
		job, err := h.ansibleJobRepo.WithContext(c.Request.Context()).GetByID(jobID)
		if err != nil {
			writeRunnerJobReadError(c, err)
			return uuid.Nil, nil, nil
		}
		if !h.authorizeRunnerForAnsibleJob(c, job, true) {
			return uuid.Nil, nil, nil
		}
		org, pool, err := h.ansibleJobOrgAndPool(job)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return uuid.Nil, nil, nil
		}
		return org, pool, func(tx *gorm.DB) bool {
			var current models.AnsibleJob
			if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).First(&current, "id = ?", job.ID).Error; err != nil {
				writeRunnerJobReadError(c, err)
				return false
			}
			if current.Attempt != job.Attempt || current.RunnerID == nil || *current.RunnerID != *job.RunnerID {
				writeHandoutTerminal(c, "the job is no longer held by this attempt")
				return false
			}
			scoped := *h
			scoped.db = tx
			return scoped.authorizeRunnerForAnsibleJob(c, &current, true) && !refuseFinishedAnsibleJob(c, &current)
		}
	case models.JobTypeTofuRun:
		run, ok := h.loadRunForJob(c)
		if !ok {
			return uuid.Nil, nil, nil
		}
		org, pool, err := h.runOrgAndPool(run)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return uuid.Nil, nil, nil
		}
		return org, pool, h.lockActiveRun(c, run, "SHARE")
	}
	jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Job not found")
	return uuid.Nil, nil, nil
}

// serveCacheEntry streams an entry and records its use.
func (h *RunnerAgentHandler) serveCacheEntry(c *gin.Context, entry *models.CacheEntry) {
	if h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotImplemented, "Object storage not configured")
		return
	}
	body, err := h.storageClient.GetStream(c.Request.Context(), entry.ObjectKey())
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Cache entry not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	defer func() { _ = body.Close() }()
	if err := h.db.Model(&models.CacheEntry{}).Where("id = ?", entry.ID).Update("last_used_at", time.Now()).Error; err != nil {
		logger.Warnf("Failed to record the use of cache entry %s: %v", entry.ID, err)
	}
	c.DataFromReader(http.StatusOK, entry.SizeBytes, "application/octet-stream", body, nil)
}

// cacheOrgAndPool resolves the organization and pool a launcher's cache read is for: a customer
// launcher's own (naming another organization is refused), or for a hosted launcher the hosted pool of
// the organization it names, which must be one whose work it holds right now.
func (h *RunnerAgentHandler) cacheOrgAndPool(c *gin.Context) (uuid.UUID, *uuid.UUID, bool) {
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return uuid.Nil, nil, false
	}
	raw := strings.TrimSpace(c.Query("organization"))
	if !runner.IsHosted() {
		own := runner.OrgID()
		if raw != "" && raw != own.String() {
			writeRunnerForbidden(c, "a launcher of an agent pool reaches its own organization's cache only")
			return uuid.Nil, nil, false
		}
		return own, runner.AgentPoolID, true
	}
	if raw == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "a hosted launcher names the organization of the cache it reaches")
		return uuid.Nil, nil, false
	}
	org, err := uuid.Parse(raw)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "organization must be an organization id")
		return uuid.Nil, nil, false
	}
	holds, err := h.hostedRunnerHolds(runner.ID, org)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return uuid.Nil, nil, false
	}
	if !holds {
		writeRunnerForbidden(c, "this hosted launcher holds no work of that organization")
		return uuid.Nil, nil, false
	}
	var pool models.AgentPool
	err = h.db.Select("id").First(&pool, "organization_id = ? AND kind = ?", org, models.AgentPoolKindHosted).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return org, nil, true
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return uuid.Nil, nil, false
	}
	return org, &pool.ID, true
}

// hostedRunnerHolds reports whether a hosted runner holds an unfinished run, Ansible job or work
// item of the organization.
func (h *RunnerAgentHandler) hostedRunnerHolds(runnerID, org uuid.UUID) (bool, error) {
	var n int64
	err := h.db.Model(&models.Run{}).
		Joins("JOIN workspaces ON workspaces.id = runs.workspace_id AND workspaces.deleted_at IS NULL").
		Joins("JOIN projects ON projects.id = workspaces.project_id AND projects.deleted_at IS NULL").
		Where("runs.runner_id = ? AND projects.organization_id = ? AND runs.status NOT IN ?", runnerID, org, finishedRunStatuses).
		Count(&n).Error
	if err != nil || n > 0 {
		return n > 0, err
	}
	err = h.db.Model(&models.AnsibleJob{}).
		Joins("JOIN projects ON projects.id = ansible_jobs.project_id AND projects.deleted_at IS NULL").
		Where("ansible_jobs.runner_id = ? AND projects.organization_id = ? AND ansible_jobs.status NOT IN ?", runnerID, org, finishedAnsibleJobStatuses).
		Count(&n).Error
	if err != nil || n > 0 {
		return n > 0, err
	}
	err = h.db.Model(&models.WorkItem{}).Scopes(repository.LiveScope("work_items")).
		Where("runner_id = ? AND organization_id = ? AND status NOT IN ?", runnerID, org, []string{models.WorkItemStatusCompleted, models.WorkItemStatusFailed, models.WorkItemStatusCanceled}).
		Count(&n).Error
	return n > 0, err
}

// GetCacheEntry serves an entry of the cache of the pool a launcher serves to that launcher, which places it in its
// node-local read-through copy after verifying its sha256 (decision 19). Entries are verified public
// content, not job artifacts, so the runner token reaches them.
//
// GET /api/v2/runner/cache/:kind/:sha256
func (h *RunnerAgentHandler) GetCacheEntry(c *gin.Context) {
	kind, sum := c.Param("kind"), c.Param("sha256")
	if !cacheKey(c, kind, sum) {
		return
	}
	scoped := *h
	scoped.db = h.db.WithContext(c.Request.Context())
	h = &scoped
	org, pool, ok := h.cacheOrgAndPool(c)
	if !ok {
		return
	}
	var entry models.CacheEntry
	err := poolCache(h.db, org, pool).Where("kind = ? AND sha256 = ?", kind, sum).First(&entry).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Cache entry not found")
		return
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	h.serveCacheEntry(c, &entry)
}

// cacheUpload is an entry a launcher's populator wants to store, as the request names it.
type cacheUpload struct {
	promotion               uuid.UUID
	kind, sum               string
	name, version, platform string
}

// uploadRefusal is why a cache upload is not authorized: the detail of its 403.
type uploadRefusal string

func (r uploadRefusal) Error() string { return string(r) }

// roleCommit is the commit a role's version ends with, after the reported tag and an "@": the
// populator pins the tag to the commit it verified. A commit ID is a SHA-1 or a SHA-256.
var roleCommit = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// authorizeCacheUpload returns the promotion that authorizes u for runner (#1462): a pending one of
// that launcher that names the pool the launcher still serves and the entry it uploads. A promotion
// already promoted with the same kind and digest is returned too, for a launcher that lost the first
// answer; its status says there is nothing left to store. Any other upload is an uploadRefusal. With
// lock, db is the storing transaction, and the promotion and the launcher stay as checked until it ends.
func authorizeCacheUpload(db *gorm.DB, runner *models.Runner, u cacheUpload, lock bool) (*models.CachePromotion, error) {
	reading := func(strength string) *gorm.DB {
		if lock {
			return db.Clauses(clause.Locking{Strength: strength})
		}
		return db
	}
	var p models.CachePromotion
	err := reading("UPDATE").First(&p, "id = ? AND runner_id = ?", u.promotion, runner.ID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, uploadRefusal("an upload names a pending promotion of this launcher")
	}
	if err != nil {
		return nil, fmt.Errorf("reading the cache promotion: %w", err)
	}
	kind, _ := p.Entry["kind"].(string)
	if p.Status == models.CachePromotionPromoted && kind == u.kind && p.EntrySHA256 != nil && *p.EntrySHA256 == u.sum {
		return &p, nil
	}
	if p.Status != models.CachePromotionPending {
		return nil, uploadRefusal("the promotion is already settled")
	}
	if p.AgentPoolID == nil {
		return nil, uploadRefusal("the promotion names no agent pool")
	}
	var current models.Runner
	if err := reading("SHARE").First(&current, "id = ?", runner.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, uploadRefusal("the launcher is no longer registered")
		}
		return nil, fmt.Errorf("reading the launcher: %w", err)
	}
	if !current.IsHosted() && (current.OrgID() != p.OrganizationID || current.PoolID() != *p.AgentPoolID) {
		return nil, uploadRefusal("the launcher no longer serves the promotion's agent pool")
	}
	name, _ := p.Entry["name"].(string)
	version, _ := p.Entry["version"].(string)
	platform, _ := p.Entry["platform"].(string)
	sameVersion := u.version == version
	if kind == string(runnercontract.CacheKindRole) {
		commit, ok := strings.CutPrefix(u.version, version+"@")
		sameVersion = ok && roleCommit.MatchString(commit)
	}
	if u.kind != kind || u.name != name || u.platform != platform || !sameVersion {
		return nil, uploadRefusal("the upload is not the entry the promotion names")
	}
	return &p, nil
}

// writeCacheUploadError answers an upload authorizeCacheUpload or storeCacheEntry did not accept.
func writeCacheUploadError(c *gin.Context, err error) {
	var refusal uploadRefusal
	if errors.As(err, &refusal) {
		writeRunnerForbidden(c, refusal.Error())
		return
	}
	jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
}

// PutCacheEntry stores an entry the launcher's populator verified against its source (#933, D7,
// AC34), in the part of the cache that belongs to the promotion's pool (#1462). The API re-hashes the
// body and refuses one that does not hash to its key, so a populator can place nothing under a digest
// it does not have; a job token never reaches this route. The promotion is checked before the body is
// read, so a refused upload costs nothing, and again in the transaction that stores the entry.
//
// PUT /api/v2/runner/cache/:kind/:sha256?promotion=&organization=&name=&version=&platform=&source=&verification=
func (h *RunnerAgentHandler) PutCacheEntry(c *gin.Context) {
	kind, sum := c.Param("kind"), c.Param("sha256")
	if !cacheKey(c, kind, sum) {
		return
	}
	verification := c.DefaultQuery("verification", models.CacheVerified)
	if verification != models.CacheVerified && verification != models.CacheVerifiedOffline {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "verification is verified or offline")
		return
	}
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	promotion, err := uuid.Parse(strings.TrimSpace(c.Query("promotion")))
	if err != nil {
		writeRunnerForbidden(c, "an upload names a pending promotion of this launcher")
		return
	}
	db := h.db.WithContext(c.Request.Context())
	upload := cacheUpload{promotion: promotion, kind: kind, sum: sum, name: c.Query("name"), version: c.Query("version"), platform: c.Query("platform")}
	p, err := authorizeCacheUpload(db, runner, upload, false)
	if err != nil {
		writeCacheUploadError(c, err)
		return
	}
	if org := strings.TrimSpace(c.Query("organization")); org != "" && org != p.OrganizationID.String() {
		writeRunnerForbidden(c, "the promotion belongs to another organization")
		return
	}
	if p.Status == models.CachePromotionPromoted {
		_, _ = io.Copy(io.Discard, io.LimitReader(c.Request.Body, MaxCacheEntryBytes))
		c.Status(http.StatusOK)
		return
	}
	if h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotImplemented, "Object storage not configured")
		return
	}

	// Spool to disk while hashing, so a large entry never sits in memory and nothing reaches the
	// store before its digest is known.
	spool, err := os.CreateTemp("", "cache-entry-*")
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	defer func() { _ = spool.Close(); _ = os.Remove(spool.Name()) }()
	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(spool, hasher), io.LimitReader(c.Request.Body, MaxCacheEntryBytes+1))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "reading the entry")
		return
	}
	if size > MaxCacheEntryBytes {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", "a cache entry is at most 1 GiB")
		return
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != sum {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "the body's sha256 is "+got+", not the key it was uploaded under")
		return
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	entry := &models.CacheEntry{
		OrganizationID: p.OrganizationID, AgentPoolID: p.AgentPoolID, Kind: kind, SHA256: sum, SizeBytes: size,
		Verification: verification, Name: upload.name, Version: truncate(upload.version, 200), Platform: upload.platform,
		SourceURL: urlredact.WithoutCredentials(c.Query("source")),
	}
	if err := h.storageClient.PutStream(c.Request.Context(), entry.ObjectKey(), spool, size); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	stored, err := h.storeCacheEntry(db, runner, upload, entry)
	if err != nil {
		writeCacheUploadError(c, err)
		return
	}
	if !stored {
		c.Status(http.StatusOK)
		return
	}
	c.Status(http.StatusCreated)
}

// storeCacheEntry records entry and settles its promotion in one transaction, if the upload is still
// authorized. It reports false when the pool already held the digest: another launcher of the pool
// stored it, or this upload ran twice at once. When a cleanup removed the object after it was written,
// nothing is recorded and the promotion stays pending, so the launcher uploads it again.
func (h *RunnerAgentHandler) storeCacheEntry(db *gorm.DB, runner *models.Runner, u cacheUpload, entry *models.CacheEntry) (bool, error) {
	var stored bool
	err := db.Transaction(func(tx *gorm.DB) error {
		p, err := authorizeCacheUpload(tx, runner, u, true)
		if err != nil || p.Status == models.CachePromotionPromoted {
			return err
		}
		if err := cachejanitor.LockObject(tx, entry.ObjectKey()); err != nil {
			return err
		}
		object, err := h.storageClient.GetStream(tx.Statement.Context, entry.ObjectKey())
		if err != nil {
			return fmt.Errorf("checking the stored cache object: %w", err)
		}
		_ = object.Close()
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(entry)
		if res.Error != nil {
			return fmt.Errorf("storing the cache entry: %w", res.Error)
		}
		stored = res.RowsAffected > 0
		if err := tx.Model(p).Updates(map[string]any{"status": models.CachePromotionPromoted, "entry_sha256": u.sum, "updated_at": time.Now()}).Error; err != nil {
			return fmt.Errorf("settling the cache promotion: %w", err)
		}
		return nil
	})
	return stored && err == nil, err
}

// truncate cuts s to at most n bytes.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
