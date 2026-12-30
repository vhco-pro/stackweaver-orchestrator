// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/snapshotbudget"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

// The cache descriptor (#933, D7): the entries of a job's pool's part of its organization's cache
// (#1462) that the job's configuration names, by digest. The launcher prepares its read-only node-local copy from it and
// the executor reads each entry, verified, from that copy or its blob route. Nothing of another
// pool's or organization's cache is ever named.

// maxDescriptorFileBytes bounds the lock or requirements file a descriptor is read from.
const maxDescriptorFileBytes = cachedesc.MaxLockFileBytes

func describeProviderLock(input *models.RunnerPlanInput) *runnercontract.ProviderLockAssignment {
	mode := input.ProviderLockMode
	if mode == "" {
		mode = settings.ProviderLockUpdate
	}
	return &runnercontract.ProviderLockAssignment{
		Mode: mode, Level: input.ProviderLockLevel, LockFileSHA256: hex.EncodeToString(input.LockDigest),
	}
}

func (h *RunnerAgentHandler) checkProviderLockCapability(c *gin.Context, run *models.Run, assignment *runnercontract.ProviderLockAssignment) bool {
	if assignment == nil || assignment.Mode != settings.ProviderLockReadonly || runnerCan(c, runnercontract.CapabilityProviderLockReadonly) {
		return true
	}
	name := "assigned launcher"
	if run.RunnerID != nil {
		name = run.RunnerID.String()
		if runner, err := h.runnerRepo.GetByID(*run.RunnerID); err == nil {
			name = runner.Name
		}
	}
	jsonapi.WriteError(c, http.StatusConflict, "Provider lock", fmt.Sprintf("Please upgrade launcher %s to run with a read-only provider lock file.", name))
	return false
}

func (h *RunnerAgentHandler) prepareProviderLock(c *gin.Context, run *models.Run, tarball []byte, input *models.RunnerPlanInput, response *runnercontract.TofuArtifacts) bool {
	if run.Status != models.RunStatusPlanning {
		return h.checkProviderLockCapability(c, run, response.ProviderLock)
	}
	stored, found, err := repository.NewRunRepository(h.db).RunnerPlanInput(c.Request.Context(), run.ID, input.Attempt)
	if err != nil {
		writeRunnerPlanError(c, err)
		return false
	}
	if found {
		response.ProviderLock = describeProviderLock(&stored)
		return h.checkProviderLockCapability(c, run, response.ProviderLock)
	}
	ws := &run.Workspace
	mode := settings.EffectiveProviderLockMode(providerLockDefault(os.Getenv), ws.Project.Organization.ProviderLockMode, ws.Project.ProviderLockMode, ws.ProviderLockMode)
	input.ProviderLockMode, input.ProviderLockLevel = mode.Value, string(mode.Level)
	response.ProviderLock = describeProviderLock(input)
	if !h.checkProviderLockCapability(c, run, response.ProviderLock) {
		return false
	}
	if len(tarball) == 0 {
		input.CommittedProviders = map[string]models.ProviderLockSelection{}
		return true
	}
	workingDirectory, prepared, err := repository.RunWorkingDirectory(c.Request.Context(), h.db, run)
	if err != nil {
		writeRunnerPlanError(c, err)
		return false
	}
	lockPath := path.Join(strings.Trim(workingDirectory, "/"), cachedesc.LockFileName)
	files, err := cachedesc.ReadFromTarGz(bytes.NewReader(tarball), []string{lockPath}, maxDescriptorFileBytes)
	if errors.Is(err, cachedesc.ErrFileTooLarge) {
		err = errors.New("the committed lock file exceeds 1 MiB")
	}
	if err == nil {
		data, present := files[lockPath]
		if present {
			digest := sha256.Sum256(data)
			input.LockDigest, input.LockSizeBytes = digest[:], int64(len(data))
			response.ProviderLock = describeProviderLock(input)
			// A command can write any lock file, so a prepared one is taken as committed only
			// when the repository holds it (D5).
			if prepared && mode.Value == settings.ProviderLockReadonly && !h.lockFileOfSource(c, run, data) {
				return false
			}
		}
		input.CommittedProviders, err = cachedesc.ParseLockSelections(data)
	}
	if err == nil && mode.Value == settings.ProviderLockReadonly {
		err = validateCommittedLock(input.CommittedProviders)
	}
	if err != nil && mode.Value == settings.ProviderLockReadonly {
		jsonapi.WriteError(c, http.StatusConflict, "Provider lock", err.Error())
		return false
	}
	return true
}

// lockFileChecks bounds how many source archives are opened for their lock file at once: a sealed
// one is held in memory as a whole, up to about three times its size while it is opened.
var lockFileChecks = make(chan struct{}, 2)

// lockFileOrganizations holds one place for each organization among those.
var lockFileOrganizations sync.Map

func lockFileChecksOf(organization uuid.UUID) chan struct{} {
	places, _ := lockFileOrganizations.LoadOrStore(organization, make(chan struct{}, 1))
	return places.(chan struct{})
}

// lockFileOfSource reports whether the prepared lock file of run is a file of the source archive its
// preparation keeps, and refuses the handout when it is not or cannot be read.
func (h *RunnerAgentHandler) lockFileOfSource(c *gin.Context, run *models.Run, lock []byte) bool {
	const refusal = "the lock file of the preparation is not a file of the repository: with a read-only provider lock file, commit it and copy it into the working directory"
	var preparation models.Preparation
	err := h.db.WithContext(c.Request.Context()).Select("source_archive_key").
		Where("configuration_version_id = ?", *run.ConfigurationVersionID).Take(&preparation).Error
	var organization uuid.UUID
	if err == nil {
		err = h.db.WithContext(c.Request.Context()).Model(&models.Workspace{}).Select("projects.organization_id").
			Joins("JOIN projects ON projects.id = workspaces.project_id AND projects.deleted_at IS NULL").Where("workspaces.id = ?", run.WorkspaceID).Row().Scan(&organization)
	}
	if err == nil {
		// The organization's place first, so that one that waits for it holds none of the others.
		for _, places := range []chan struct{}{lockFileChecksOf(organization), lockFileChecks} {
			select {
			case places <- struct{}{}:
				defer func() { <-places }()
			case <-c.Request.Context().Done():
				jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "the lock file check of the repository is busy")
				return false
			}
		}
		var source io.ReadCloser
		if source, err = h.storageClient.GetStream(c.Request.Context(), preparation.SourceArchiveKey); err == nil {
			defer func() { _ = source.Close() }()
			var found bool
			if found, err = cachedesc.ContainsContent(contextReader{ctx: c.Request.Context(), r: source}, lock); found {
				return true
			}
		}
	}
	if err != nil {
		logger.Errorf("Reading the source archive of run %s for its lock file: %v", run.ID, err)
		jsonapi.WriteError(c, http.StatusConflict, "Provider lock", "the source archive of the repository cannot be read to check the lock file")
		return false
	}
	jsonapi.WriteError(c, http.StatusConflict, "Provider lock", refusal)
	return false
}

func validateCommittedLock(providers map[string]models.ProviderLockSelection) error {
	for _, source := range slices.Sorted(maps.Keys(providers)) {
		if len(providers[source].Hashes) == 0 {
			return fmt.Errorf("provider %s has no hashes in the committed lock file", source)
		}
	}
	return nil
}

var gitCommitPin = regexp.MustCompile(`^[0-9a-f]{40}$`)

// gitCommitsPerSource bounds how many cached commits of one git source on a branch or tag a job
// is named: its ref most likely resolves to one of the newest.
const gitCommitsPerSource = 3

// descriptor builds the descriptor of pool's entries for jobID; nil when there are none.
func descriptor(org, pool uuid.UUID, jobID string, entries []models.CacheEntry) *runnercontract.CacheDescriptor {
	if len(entries) == 0 {
		return nil
	}
	d := &runnercontract.CacheDescriptor{OrganizationID: org.String(), AgentPoolID: pool.String()}
	seen := map[string]bool{}
	for _, e := range entries {
		key := e.Kind + "/" + e.SHA256
		if seen[key] {
			continue
		}
		seen[key] = true
		d.Entries = append(d.Entries, runnercontract.CacheEntryRef{
			CacheEntry: runnercontract.CacheEntry{
				Kind: runnercontract.CacheKind(e.Kind), Name: e.Name, Version: e.Version, Platform: e.Platform,
				SHA256: e.SHA256, SizeBytes: e.SizeBytes,
			},
			Path: "/api/v2/runner/jobs/" + jobID + "/blob/cache/" + e.Kind + "/" + e.SHA256,
		})
	}
	return d
}

// runCacheDescriptor resolves a run's entries: the tofu release of its version, and the provider
// packages its dependency lock file pins, matched by name, version and zh: digest, of those the
// run's pool holds.
func (h *RunnerAgentHandler) runCacheDescriptor(ctx context.Context, run *models.Run, version string, tarball []byte) *runnercontract.CacheDescriptor {
	org, pool, err := h.runOrgAndPool(run)
	if err != nil {
		logger.Warnf("Reading the pool of run %s for its cache entries: %v", run.ID, err)
		return nil
	}
	if pool == nil {
		return nil
	}
	var entries []models.CacheEntry
	if version != "" {
		var tofu []models.CacheEntry
		if err := poolCache(h.db, org, pool).Where("kind = ? AND name = ? AND version = ?", runnercontract.CacheKindTofu, "tofu", version).Find(&tofu).Error; err != nil {
			logger.Warnf("Reading the tofu cache entries of run %s: %v", run.ID, err)
		}
		entries = append(entries, tofu...)
	}
	if len(tarball) > 0 {
		working, _, err := repository.RunWorkingDirectory(ctx, h.db, run)
		if err != nil {
			logger.Warnf("Reading the working directory of run %s for its cache entries: %v", run.ID, err)
		}
		dir := strings.Trim(working, "/")
		lockPath := path.Join(dir, cachedesc.LockFileName)
		files, err := cachedesc.ReadFromTarGz(bytes.NewReader(tarball), []string{lockPath}, maxDescriptorFileBytes)
		if err != nil {
			logger.Warnf("Reading the lock file of run %s for its cache entries: %v", run.ID, err)
		}
		if data, ok := files[lockPath]; ok {
			providers, err := cachedesc.ParseLockFile(data)
			if err != nil {
				logger.Warnf("Run %s: %v", run.ID, err)
			}
			for _, p := range providers {
				zh := p.ZipHashes()
				if p.Version == "" || len(zh) == 0 {
					continue
				}
				var found []models.CacheEntry
				if err := poolCache(h.db, org, pool).Where("kind = ? AND name = ? AND version = ? AND sha256 IN ?", runnercontract.CacheKindProvider, p.Source, p.Version, zh).Find(&found).Error; err != nil {
					logger.Warnf("Reading the provider cache entries of run %s: %v", run.ID, err)
				}
				entries = append(entries, found...)
			}
		}
	}
	return descriptor(org, *pool, run.ID, entries)
}

// runCacheDescriptorFor reads a run's version and configuration and resolves its descriptor, for
// the job token, which has neither at hand.
func (h *RunnerAgentHandler) runCacheDescriptorFor(ctx context.Context, run *models.Run) *runnercontract.CacheDescriptor {
	version, err := repository.NewRunRepository(h.db).EngineVersionForRun(ctx, run)
	if err != nil {
		logger.Warnf("Reading the OpenTofu version of run %s for its cache entries: %v", run.ID, err)
	}
	var tarball []byte
	if run.ConfigurationVersionID != nil && h.storageClient != nil {
		if data, _, err := h.configTarball(ctx, run); err == nil {
			tarball = data
		}
	}
	return h.runCacheDescriptor(ctx, run, version, tarball)
}

// ansibleCacheDescriptor resolves an Ansible job's entries from the Galaxy requirements of its
// playbook's snapshot: a pinned collection or role at that version, an unpinned one at the newest
// version the job's pool caches, and a git source at its pinned commit or, on a branch or tag,
// at the repository's newest cached commits. Jobs without an assigned snapshot get no descriptor.
func (h *RunnerAgentHandler) ansibleCacheDescriptor(ctx context.Context, job *models.AnsibleJob) *runnercontract.CacheDescriptor {
	if job.PlaybookSnapshotUploadID == nil || job.PlaybookID == nil || h.playbookRepo == nil || h.storageClient == nil {
		return nil
	}
	org, pool, err := h.ansibleJobOrgAndPool(job)
	if err != nil {
		logger.Warnf("Reading the pool of job %s for its cache entries: %v", job.ID, err)
		return nil
	}
	if pool == nil {
		return nil
	}
	// A pool that caches no Ansible content has nothing to name: the job's snapshot is not read.
	var cached int64
	if err := poolCache(h.db.Model(&models.CacheEntry{}), org, pool).
		Where("kind IN ?", []runnercontract.CacheKind{runnercontract.CacheKindCollection, runnercontract.CacheKindRole, runnercontract.CacheKindGit}).
		Limit(1).Count(&cached).Error; err != nil || cached == 0 {
		return nil
	}
	playbook, err := h.playbookRepo.WithContext(ctx).GetByID(*job.PlaybookID)
	if err != nil {
		return nil
	}
	if !snapshotbudget.TryAcquire() {
		return nil
	}
	defer snapshotbudget.Release()
	upload, err := h.assignedPlaybookSnapshot(ctx, job, playbook)
	if err != nil {
		return nil
	}
	snapshot, err := h.readAssignedPlaybookSnapshot(ctx, job, upload)
	if err != nil {
		return nil
	}
	files, err := cachedesc.ReadSnapshotFiles(bytes.NewReader(snapshot), cachedesc.RequirementsFiles(job.PlaybookSnapshotPath), maxDescriptorFileBytes)
	if err != nil {
		return nil
	}
	// What the job takes from its image it never installs, so the descriptor leaves it out as the
	// executor does (#1600, D2).
	fromImage := attemptImageCollections(job.Placement, job.Attempt)
	var reqs cachedesc.Requirements
	for _, name := range cachedesc.InstalledRequirements(job.PlaybookSnapshotPath, func(name string) bool { _, ok := files[name]; return ok }) {
		file, _, err := cachedesc.ParseRequirementsWithout(files[name], fromImage)
		if err != nil {
			logger.Warnf("Job %s: %s: %v", job.ID, name, err)
			continue
		}
		reqs.Collections = append(reqs.Collections, file.Collections...)
		reqs.Roles = append(reqs.Roles, file.Roles...)
	}
	var entries []models.CacheEntry
	add := func(kind runnercontract.CacheKind, r cachedesc.Requirement) {
		q := poolCache(h.db, org, pool).Where("kind = ?", kind)
		switch {
		case !r.Galaxy():
			if r.Type != "git" || kind != runnercontract.CacheKindCollection {
				return
			}
			// A git source is cached by its repository and commit. A pinned commit names that
			// entry; a branch, a tag or the default branch moves, so the repository's newest
			// cached commits are named and the executor takes the one the ref resolves to.
			repo, _ := cachedesc.GitSource(r.Name)
			git := poolCache(h.db, org, pool).Where("kind = ? AND name = ?", runnercontract.CacheKindGit, repo)
			if gitCommitPin.MatchString(r.Version) {
				git = git.Where("version = ?", r.Version)
			}
			var found []models.CacheEntry
			if err := git.Order("created_at DESC").Limit(gitCommitsPerSource).Find(&found).Error; err == nil {
				entries = append(entries, found...)
			}
			return
		case kind == runnercontract.CacheKindRole && r.Version != "":
			// A role entry's version is the tag and the commit it resolved to.
			q = q.Where("name = ? AND version LIKE ?", r.Name, escapeLike(r.Version)+"@%")
		case r.Pinned():
			q = q.Where("name = ? AND version = ?", r.Name, strings.TrimPrefix(r.Version, "="))
		default:
			q = q.Where("name = ?", r.Name)
		}
		var e models.CacheEntry
		if err := q.Order("created_at DESC").First(&e).Error; err == nil {
			entries = append(entries, e)
		}
	}
	for _, r := range reqs.Collections {
		add(runnercontract.CacheKindCollection, r)
	}
	for _, r := range reqs.Roles {
		add(runnercontract.CacheKindRole, r)
	}
	return descriptor(org, *pool, job.ID.String(), entries)
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
