// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The runner routes of a prepare item (D4). Its command runs the repository's code, so everything
// its job token reaches is that code's too: the captured source, its own log and status, and the
// upload of its result.

// blobPreparationSource is the blob name of a prepare item's source archive.
const blobPreparationSource = "source.tar.gz"

// preparationOf is the preparation of a prepare item while its run waits for it (D6). Its error is
// otherwise repository.ErrPreparationNotAwaited.
func preparationOf(ctx context.Context, db *gorm.DB, item *models.WorkItem) (*models.Preparation, error) {
	if item.PreparationID == nil {
		return nil, repository.ErrPreparationNotAwaited
	}
	return repository.NewPreparationRepository(db).Awaited(ctx, *item.PreparationID)
}

// stillAwaited is preparationOf for a caller that only asks whether the item may be handed out.
func stillAwaited(ctx context.Context, db *gorm.DB, item *models.WorkItem) error {
	_, err := preparationOf(ctx, db, item)
	return err
}

// preparationArtifacts fills art with what a prepare item gets: the source archive, the tool and its
// command, the two directories and the OpenTofu version. The caller adds the mirror, without the Galaxy
// servers for this kind. No variable, state, registry token, clone credential or identity (D4).
func (h *RunnerAgentHandler) preparationArtifacts(ctx context.Context, item *models.WorkItem, gate *handoutGate, art *runnercontract.WorkItemArtifacts) error {
	p, err := preparationOf(ctx, h.db, item)
	if errors.Is(err, repository.ErrPreparationNotAwaited) {
		// The final authorization refuses the handout, and nothing is settled.
		return nil
	}
	if err != nil {
		return err
	}
	if item.RunID == nil {
		return fmt.Errorf("the work item names no run: %w", ansible.ErrInvalidInput)
	}
	var run models.Run
	if err := h.db.WithContext(ctx).Omit("PlanOutput").Preload("Workspace.Project.Organization").First(&run, "id = ?", *item.RunID).Error; err != nil {
		return fmt.Errorf("loading run %s: %w", *item.RunID, err)
	}
	version, err := repository.NewRunRepository(h.db).EngineVersionForRun(ctx, &run)
	if err != nil {
		return fmt.Errorf("reading the OpenTofu version of run %s: %w", run.ID, err)
	}
	if version == "" {
		return userRefusal{text: repository.RunErrorNoMatchingEngineVersion, cause: ansible.ErrInvalidInput}
	}
	if h.storageClient == nil {
		return errors.New("object storage is not configured")
	}
	source, err := h.storageClient.Get(ctx, p.SourceArchiveKey)
	if errors.Is(err, storage.ErrNotFound) {
		return userRefusal{text: "the captured source of the preparation is no longer stored", cause: ansible.ErrInvalidInput}
	}
	if err != nil {
		return fmt.Errorf("reading the source of preparation %s: %w", p.ID, err)
	}
	job := &runnercontract.PreparationJob{
		Tool: p.Tool, Command: p.Command, Directory: p.Directory, TofuVersion: version,
		Environment: h.preparationLanguage(p, p.ConfigurationVersion).Environment,
	}
	if chosen := p.ConfigurationVersion.PreparationSettings; chosen != nil {
		job.WorkingDirectory = strings.TrimPrefix(path.Clean("/"+chosen.WorkingDirectory), "/")
	}
	if gate.blobs && len(source) > h.inlineLimit() {
		job.SourceBlob = blobRef(item.ID, blobPreparationSource, source)
	} else {
		job.Source = base64.StdEncoding.EncodeToString(source)
	}
	art.Preparation = job
	return nil
}

// preparationLanguage is the definition's entry for the language of a preparation, the zero value
// when the files did not tell it. The package manager is the one the capture of cv recorded. A project
// without a lock file the definition knows gets the first entry of its language, whose environment is
// that of every entry of the language.
func (h *RunnerAgentHandler) preparationLanguage(p *models.Preparation, cv *models.ConfigurationVersion) preparation.Language {
	definition, ok := h.preparationTools().Lookup(p.Tool)
	if !ok {
		return preparation.Language{}
	}
	if l, ok := definition.Language(p.Language, recordedPackageManager(p, cv)); ok {
		return l
	}
	for _, l := range definition.Languages {
		if l.Name == p.Language {
			return l
		}
	}
	return preparation.Language{}
}

// recordedPackageManager is the package manager the capture of cv found, "" when it found none.
func recordedPackageManager(p *models.Preparation, cv *models.ConfigurationVersion) string {
	found, err := runnercontract.StoredManifest(cv.CaptureManifest)
	if err != nil || found == nil || found.Preparation == nil || found.Preparation.Tool != p.Tool {
		return ""
	}
	return found.Preparation.PackageManager
}

// getPreparationSource serves a prepare item's source archive to the attempt that holds it, for as
// long as its run waits. A retried read is answered again.
func (h *RunnerAgentHandler) getPreparationSource(c *gin.Context, item *models.WorkItem, name string) {
	if !h.authorizeRunnerForWorkItem(c, item, true) {
		return
	}
	if name != blobPreparationSource {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "No such blob")
		return
	}
	ctx := c.Request.Context()
	p, err := preparationOf(ctx, h.db, item)
	if errors.Is(err, repository.ErrPreparationNotAwaited) {
		writeHandoutTerminal(c, err.Error())
		return
	}
	if err != nil || h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	data, err := h.storageClient.Get(ctx, p.SourceArchiveKey)
	if errors.Is(err, storage.ErrNotFound) {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Blob not found")
		return
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	// The claim and the run are read again after the storage read, which holds no lock.
	if !h.finalizeHandout(c, item.OrganizationID, func(tx *gorm.DB) bool { return lockHeldWorkItem(c, tx, item) }, func(tx *gorm.DB) error {
		err := stillAwaited(ctx, tx, item)
		if errors.Is(err, repository.ErrPreparationNotAwaited) {
			writeHandoutTerminal(c, err.Error())
			return errHandoutRefused
		}
		return err
	}) {
		return
	}
	c.Data(http.StatusOK, "application/octet-stream", data)
}

const oversizedPreparation = "the prepared files exceed the size limit"

// preparationUploads holds the work items whose prepared files are being taken. The handler is copied
// for each job token, so this is not a field of it.
var preparationUploads sync.Map

// sealedUploadLimit is the largest archive an upload under key may hold and what says that one is
// larger: the protocol's own limit, or the smaller size the installation stores encrypted.
func sealedUploadLimit(client storage.Client, key string, limit int64, oversized string) (int64, string) {
	if sealed := storage.SealedLimit(client, key); sealed > 0 && sealed < limit {
		return sealed, (&storage.SealedSizeError{Max: sealed}).Error()
	}
	return limit, oversized
}

// preparationStoring lets one prepared archive at a time be sealed and stored: sealing holds the
// archive and its ciphertext in memory, about 1.2 GiB for an archive of 512 MiB.
var preparationStoring = make(chan struct{}, 1)

// uploadPreparation stores what a prepare item produced: the prepared archive followed by the units,
// whose size HeaderPreparationResultSize names. The command that wrote both ran the repository's code,
// so neither is trusted and neither may cost the API more than a bounded share: a work item uploads
// once at a time, uploads share the publish places of the module snapshots and must keep a pace, the
// body goes to disk, the first refusal of its content ends the preparation, and so do a few uploads
// that the sender broke off. Everything that can refuse the upload is checked before object storage
// is written, and the version, its archive, the units and the preparation's completion are one
// transaction (D2, D6).
func (h *RunnerAgentHandler) uploadPreparation(c *gin.Context, item *models.WorkItem) {
	if item.RunID == nil || item.PreparationID == nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "this work item prepares no run")
		return
	}
	if _, err := preparationOf(c.Request.Context(), h.db, item); err != nil {
		writePreparationUploadError(c, item, err)
		return
	}
	if h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Object storage is not configured")
		return
	}
	resultSize, ok := uploadedResultSize(c)
	if !ok {
		return
	}
	archiveLimit, oversized := sealedUploadLimit(h.storageClient, models.ConfigurationCaptureKey("cv", "upload"), maxSnapshotBytes, oversizedPreparation)
	limit := archiveLimit + resultSize
	if c.Request.ContentLength > limit {
		h.refusePreparationUpload(c, item, http.StatusRequestEntityTooLarge, oversized)
		return
	}
	if _, busy := preparationUploads.LoadOrStore(item.ID, struct{}{}); busy {
		c.Header("Retry-After", "5")
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "an upload of this work item is being processed")
		return
	}
	defer preparationUploads.Delete(item.ID)
	finish, ok := h.publishLimiter.admit(c, item.OrganizationID)
	if !ok {
		return
	}
	defer finish()

	// The attempt is recorded before it costs anything, so that one that ends the API counts too.
	attempts, err := h.beginPreparationUpload(c.Request.Context(), item)
	if err != nil {
		writePreparationUploadError(c, item, err)
		return
	}
	const broke = "the upload of the prepared files broke off too often"
	if attempts > maxBrokenUploads {
		ctx, cancel := detached(c)
		defer cancel()
		h.endPreparation(ctx, item, broke)
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", broke)
		return
	}
	brokenOff := h.takePreparedUpload(c, item, resultSize, limit, oversized)
	ctx, cancel := detached(c)
	defer cancel()
	switch {
	case !brokenOff:
		if err := h.db.WithContext(ctx).Exec("UPDATE preparations SET broken_uploads = broken_uploads - 1 WHERE id = ?", *item.PreparationID).Error; err != nil {
			logger.Errorf("settling an upload of work item %s: %v", item.ID, err)
		}
	case attempts >= maxBrokenUploads:
		h.endPreparation(ctx, item, broke)
	}
}

// beginPreparationUpload records one more upload of the item's preparation and returns how many are
// unsettled with it.
func (h *RunnerAgentHandler) beginPreparationUpload(ctx context.Context, item *models.WorkItem) (int, error) {
	var attempts int
	err := h.db.WithContext(ctx).Raw("UPDATE preparations SET broken_uploads = broken_uploads + 1 WHERE id = ? RETURNING broken_uploads",
		*item.PreparationID).Scan(&attempts).Error
	if err != nil {
		return 0, fmt.Errorf("recording the upload: %w", err)
	}
	return attempts, nil
}

// takePreparedUpload reads, judges and stores the upload and answers it. It reports whether the
// sender broke it off before that was done.
func (h *RunnerAgentHandler) takePreparedUpload(c *gin.Context, item *models.WorkItem, resultSize, limit int64, oversized string) (brokenOff bool) {
	// An upload the caller ends before it is judged or stored costs as much as one that is.
	settled := false
	defer func() { brokenOff = !settled && (brokenOff || c.Request.Context().Err() != nil) }()
	// The answer of a long upload must still leave: the server's own write timeout is for an
	// ordinary request.
	conn := http.NewResponseController(c.Writer)
	answerBy := func(d time.Duration) { _ = conn.SetWriteDeadline(time.Now().Add(d)) }
	answerBy(preparationUploadPace.Total + time.Minute)
	body := newPacedBody(c.Request.Context(), conn, http.MaxBytesReader(c.Writer, c.Request.Body, limit))
	file, size, err := spoolSnapshot(body)
	defer closeSpool(file)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		settled = true
		h.refusePreparationUpload(c, item, http.StatusRequestEntityTooLarge, oversized)
		return brokenOff
	}
	archiveSize := size - resultSize
	var onDisk *fs.PathError
	if err == nil {
		body.stop()
		answerBy(preparationUploadPace.Total)
		if archiveSize <= 0 {
			settled = true
			h.refusePreparationUpload(c, item, http.StatusBadRequest, "there are no prepared files")
			return brokenOff
		}
	} else {
		brokenOff = !errors.As(err, &onDisk)
	}
	if !acceptSnapshotBody(c, archiveSize, err, oversized) {
		return brokenOff
	}
	result := &runnercontract.PreparationResult{}
	if resultSize > 0 {
		raw := make([]byte, resultSize)
		if _, err := file.ReadAt(raw, archiveSize); err != nil {
			writePreparationUploadError(c, item, fmt.Errorf("reading the spooled result: %w", err))
			return brokenOff
		}
		if result, err = runnercontract.DecodePreparationResult(raw); err != nil {
			settled = true
			h.refusePreparationUpload(c, item, http.StatusUnprocessableEntity, err.Error())
			return brokenOff
		}
		if err := file.Truncate(archiveSize); err != nil {
			writePreparationUploadError(c, item, fmt.Errorf("cutting the result off the spooled archive: %w", err))
			return brokenOff
		}
	}
	if err := checkPreparedArchive(c.Request.Context(), file, archiveSize, result.Units); err != nil {
		if c.Request.Context().Err() != nil {
			writePreparationUploadError(c, item, err)
			return brokenOff
		}
		settled = true
		h.refusePreparationUpload(c, item, http.StatusUnprocessableEntity, err.Error())
		return brokenOff
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		writePreparationUploadError(c, item, fmt.Errorf("rewinding the spooled archive: %w", err))
		return brokenOff
	}

	select {
	case preparationStoring <- struct{}{}:
		defer func() { <-preparationStoring }()
	case <-c.Request.Context().Done():
		writePreparationUploadError(c, item, c.Request.Context().Err())
		return brokenOff
	}
	run, conflict, err := h.storePreparation(c.Request.Context(), item, file, archiveSize, result.Units)
	switch {
	case err != nil:
		writePreparationUploadError(c, item, err)
	case conflict != "":
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", conflict)
	default:
		settled = true
		h.wakeRunPool(c, run)
		c.Status(http.StatusOK)
	}
	return brokenOff
}

// refusePreparationUpload answers a result no honest preparation makes and ends the preparation with
// that reason, so that the next attempt is refused before its body is read.
func (h *RunnerAgentHandler) refusePreparationUpload(c *gin.Context, item *models.WorkItem, status int, reason string) {
	ctx, cancel := detached(c)
	defer cancel()
	h.endPreparation(ctx, item, reason)
	jsonapi.WriteError(c, status, http.StatusText(status), reason)
}

// detached is a context for what must be recorded also when the caller of c is gone.
func detached(c *gin.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(c.Request.Context()), 10*time.Second)
}

// endPreparation fails the preparation the item still holds.
func (h *RunnerAgentHandler) endPreparation(ctx context.Context, item *models.WorkItem, reason string) {
	err := h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var run models.Run
		if err := tx.Select("workspace_id").Take(&run, "id = ?", *item.RunID).Error; err != nil {
			return fmt.Errorf("reading the run of the preparation: %w", err)
		}
		if err := repository.NewWorkspaceRepository(tx).LockMutation(run.WorkspaceID); err != nil {
			return err
		}
		var locked models.WorkItem
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "status", "runner_id", "attempt").First(&locked, "id = ?", item.ID).Error; err != nil {
			return err
		}
		if heldConflict(&locked, item) != "" {
			return nil
		}
		return ansible.FailPreparation(tx, item, "preparing the configuration failed: "+reason)
	})
	if err != nil {
		logger.Errorf("ending the preparation of work item %s after a refused upload: %v", item.ID, err)
		return
	}
	h.wakeBehindClaim(ctx, item.ID)
}

// storePreparation makes the prepared archive the version's own. The object is sealed and written
// first, holding no lock; then the locks of a snapshot's upload are taken, in the same order, and the
// upload is refused when the item is held no longer.
func (h *RunnerAgentHandler) storePreparation(ctx context.Context, item *models.WorkItem, archive io.Reader, size int64, units []preparation.Unit) (*models.Run, string, error) {
	var run models.Run
	p, err := preparationOf(ctx, h.db, item)
	if err != nil {
		return &run, "", err
	}
	// Each upload writes an object of its own, so a late write of a rolled back one lands where
	// nothing reads.
	key := models.ConfigurationCaptureKey(*p.ConfigurationVersionID, uuid.NewString())
	// The object is removed unless the transaction ran to its end: a write that failed may still
	// have landed. A commit whose outcome is unknown keeps it.
	keep := false
	defer func() {
		if keep {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := h.storageClient.Delete(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			logger.Warnf("removing the unused prepared configuration %s: %v", key, err)
		}
	}()
	if err := h.storageClient.PutStream(ctx, key, archive, size); err != nil {
		return &run, "", fmt.Errorf("storing the prepared configuration of work item %s: %w", item.ID, err)
	}
	conflict := ""
	err = h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Select("workspace_id").Take(&run, "id = ?", *item.RunID).Error; err != nil {
			return fmt.Errorf("reading the run of the preparation: %w", err)
		}
		if err := repository.NewWorkspaceRepository(tx).LockMutation(run.WorkspaceID); err != nil {
			return err
		}
		var locked models.WorkItem
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "status", "runner_id", "attempt").First(&locked, "id = ?", item.ID).Error; err != nil {
			return err
		}
		if conflict = heldConflict(&locked, item); conflict != "" {
			return nil
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "workspace_id", "agent_pool_id", "configuration_version_id").
			First(&run, "id = ?", *item.RunID).Error; err != nil {
			return err
		}
		if _, err := preparationOf(ctx, tx, item); err != nil {
			return err
		}
		res := tx.Model(&models.ConfigurationVersion{}).
			Where("id = ? AND status = ?", *p.ConfigurationVersionID, models.ConfigurationVersionStatusFetching).
			Updates(map[string]any{"status": models.ConfigurationVersionStatusUploaded, "archive_key": key})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return repository.ErrPreparationNotAwaited
		}
		completed, err := repository.NewPreparationRepository(tx).Complete(ctx, p.ID, units)
		if err != nil {
			return err
		}
		if !completed {
			return repository.ErrPreparationNotAwaited
		}
		keep = true
		return nil
	})
	return &run, conflict, err
}

func writePreparationUploadError(c *gin.Context, item *models.WorkItem, err error) {
	switch {
	case errors.Is(err, repository.ErrPreparationNotAwaited):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", repository.ErrPreparationNotAwaited.Error())
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Run not found")
	default:
		logger.Errorf("storing the preparation of work item %s: %v", item.ID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
	}
}

// uploadedResultSize is how much of the body the preparation's result takes, 0 when there is none, or
// answers a size no result has and returns false.
func uploadedResultSize(c *gin.Context) (int64, bool) {
	header := c.GetHeader(runnercontract.HeaderPreparationResultSize)
	if header == "" {
		return 0, true
	}
	size, err := strconv.ParseInt(header, 10, 64)
	if err != nil || size < 1 || size > runnercontract.MaxPreparationResultBytes {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the size of the preparation's result is not valid")
		return 0, false
	}
	return size, true
}

// maxBrokenUploads is how often an upload of a preparation may end unfinished: broken off by its
// sender, or cut short by the API's own end.
const maxBrokenUploads = 5

// preparationUploadPace is what an upload of prepared files must keep to: Bytes in every Window, and
// all of it within Total, which is also the time the executor gives one request.
var preparationUploadPace = struct {
	Window, Total time.Duration
	Bytes         int64
}{Window: 30 * time.Second, Total: 5 * time.Minute, Bytes: 8 << 20}

// pacedBody moves the connection's read deadline forward as long as the body keeps its pace.
type pacedBody struct {
	io.ReadCloser
	ctx      context.Context
	conn     *http.ResponseController
	end      time.Time
	received int64
}

func newPacedBody(ctx context.Context, conn *http.ResponseController, body io.ReadCloser) *pacedBody {
	b := &pacedBody{ReadCloser: body, ctx: ctx, conn: conn, end: time.Now().Add(preparationUploadPace.Total)}
	b.extend()
	return b
}

func (b *pacedBody) extend() {
	next := time.Now().Add(preparationUploadPace.Window)
	if next.After(b.end) {
		next = b.end
	}
	// A connection that takes no deadline keeps the server's own.
	_ = b.conn.SetReadDeadline(next)
}

func (b *pacedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.received += int64(n); b.received >= preparationUploadPace.Bytes && err == nil && b.ctx.Err() == nil {
		b.received = 0
		b.extend()
	}
	return n, err
}

// stop lifts the deadline once the body is in: the server reads on to notice a caller that leaves.
func (b *pacedBody) stop() {
	if b.ctx.Err() == nil {
		_ = b.conn.SetReadDeadline(time.Time{})
	}
}

// preparedArchiveLimits bound what reading an uploaded archive unpacks: never more than the plan's
// extraction takes, and past Floor no more than Ratio times the upload, which no source tree reaches.
var preparedArchiveLimits = struct {
	Floor, Ratio, Padding int64
	// NameBytes bounds the names remembered to judge later entries.
	NameBytes int
}{Floor: 512 << 20, Ratio: 100, Padding: 64 << 10, NameBytes: 64 << 20}

// parentOf is the parent of a clean relative path, empty for one without.
func parentOf(name string) string {
	return name[:max(strings.LastIndexByte(name, '/'), 0)]
}

// contextReader stops once its caller is gone.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// checkPreparedArchive reads a gzip-compressed archive of size bytes to its end and refuses one that
// cannot be read, that unpacks to too much, that the plan's extraction would refuse, that has
// anything behind the archive, or that does not hold a unit's directory. Only a directory or a file
// proves one: a link or a device does not.
func checkPreparedArchive(ctx context.Context, archive io.ReaderAt, size int64, units []preparation.Unit) error {
	missing := make(map[string]bool, len(units))
	for _, u := range units {
		missing[u.Directory] = true
	}
	// One gzip member: a reader of bytes is read no further than the member's end.
	compressed := bufio.NewReader(io.NewSectionReader(archive, 0, size))
	unzipped, err := gzip.NewReader(compressed)
	if err != nil {
		return fmt.Errorf("reading the prepared archive: %w", err)
	}
	defer func() { _ = unzipped.Close() }()
	unzipped.Multistream(false)
	limit := min(executor.ExtractLimits.Total, max(preparedArchiveLimits.Floor, preparedArchiveLimits.Ratio*size))
	tooMuch := fmt.Errorf("the prepared files unpack to more than %d MiB", limit>>20)
	// Past the limit the archive reads as cut off.
	bounded := &io.LimitedReader{R: contextReader{ctx: ctx, r: unzipped}, N: limit}
	entries := tar.NewReader(bounded)
	rules := executor.NewConfigurationEntryRules()
	// directories holds each path the archive names, true for a directory.
	directories := map[string]bool{}
	remembered := 0
	remember := func(name string, directory bool) error {
		if len(directories) >= 2*executor.ExtractLimits.Entries || remembered+len(name) > preparedArchiveLimits.NameBytes {
			return errors.New("the prepared archive holds too many directories and files to check")
		}
		directories[name], remembered = directory, remembered+len(name)
		return nil
	}
	var unpacked int64
	for {
		header, err := entries.Next()
		if errors.Is(err, io.EOF) && bounded.N > 0 {
			break
		}
		if err != nil {
			if bounded.N <= 0 {
				return tooMuch
			}
			return fmt.Errorf("reading the prepared archive: %w", err)
		}
		// A header's size is refused before its content is unpacked.
		if unpacked += max(header.Size, 0); header.Size > limit || unpacked > limit {
			return tooMuch
		}
		name, err := rules.Check(header)
		if err != nil {
			return err
		}
		isDirectory := header.Typeflag == tar.TypeDir
		if name != "." {
			for parent := parentOf(name); parent != ""; parent = parentOf(parent) {
				if known, ok := directories[parent]; ok {
					if !known {
						return fmt.Errorf("archive entry %q is below a file", header.Name)
					}
					break // its parents were recorded with it
				}
				if err := remember(parent, true); err != nil {
					return err
				}
			}
			known, ok := directories[name]
			if ok && (!known || !isDirectory) {
				return fmt.Errorf("archive entry %q replaces another", header.Name)
			}
			if !ok {
				if err := remember(name, isDirectory); err != nil {
					return err
				}
			}
		}
		if len(missing) == 0 || (!isDirectory && header.Typeflag != tar.TypeReg) {
			continue
		}
		directory := name
		if !isDirectory {
			directory = parentOf(name)
		}
		for ; directory != "" && directory != "."; directory = parentOf(directory) {
			delete(missing, directory)
		}
	}
	// The compressed stream's own checksum is read at its end. Only the zeros that pad a tar may
	// come before it, and nothing may follow it.
	behind := errors.New("the prepared files hold something behind the archive")
	rest, err := io.ReadAll(io.LimitReader(bounded.R, preparedArchiveLimits.Padding+1))
	if err != nil {
		return fmt.Errorf("reading the prepared archive: %w", err)
	}
	if int64(len(rest)) > preparedArchiveLimits.Padding || len(bytes.Trim(rest, "\x00")) != 0 {
		return behind
	}
	if _, err := compressed.ReadByte(); !errors.Is(err, io.EOF) {
		return behind
	}
	for _, u := range units {
		if missing[u.Directory] {
			return fmt.Errorf("unit %s has a directory that is not in the prepared files", u.Name)
		}
	}
	return nil
}
