// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// preparedArchive is a gzip-compressed tar holding the files.
func preparedArchive(t *testing.T, files ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for _, name := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: 2}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []interface{ Close() error }{archive, zipped} {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

// uploadPrepared uploads an archive and the bytes of a result as the item's job token.
func (f *workItemRunnerFixture) uploadPrepared(t *testing.T, id string, archive []byte, result string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	body := append(slices.Clone(archive), result...)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+id+"/snapshot", bytes.NewReader(body))
	req.Header.Set("X-Test-Key", "wp")
	if result != "" {
		req.Header.Set(runnercontract.HeaderPreparationResultSize, strconv.Itoa(len(result)))
	}
	for _, m := range mutate {
		m(req)
	}
	rec := httptest.NewRecorder()
	f.r.ServeHTTP(rec, req)
	return rec
}

// finishPreparation ends the prepare item as its executor reports it.
func (f *workItemRunnerFixture) finishPreparation(t *testing.T, id string, report JobCompleteRequest, mutate ...func(*http.Request)) {
	t.Helper()
	report.RunnerID = f.runnerA2.ID.String()
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+id+"/complete", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Key", "wp")
	for _, m := range mutate {
		m(req)
	}
	rec := httptest.NewRecorder()
	f.r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
}

// asLauncherA2 gives runner a2 a launcher key and returns what adds it to a request, as a launcher
// reports a failed image pull with its own key beside the job token.
func (f *workItemRunnerFixture) asLauncherA2(t *testing.T) func(*http.Request) {
	t.Helper()
	user := &models.User{ID: uuid.New(), ZitadelSubject: "prepare-" + uuid.NewString(), Email: uuid.NewString() + "@example.invalid"}
	if err := f.db.Create(user).Error; err != nil {
		t.Fatal(err)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	key, raw, err := keys.CreateRunnerToken(user.ID, f.runnerA2.ID, f.orgA, f.poolA, "prepare-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", key.ID).Delete(&models.APIKey{})
		f.db.Where("id = ?", user.ID).Delete(&models.User{})
	})
	f.h.apiKeyService = keys
	return func(req *http.Request) { req.Header.Set(runnercontract.LauncherKeyHeader, raw) }
}

// claimedPreparation is a prepare item that a2 holds, with its job token under "wp".
func (f *workItemRunnerFixture) claimedPreparation(t *testing.T) preparedRun {
	t.Helper()
	r := f.preparedRun(t, &models.PreparationSettings{Tool: "cdk-terrain"}, typescriptManifest(t))
	f.claim(t, "a2", r.item.ID, "wp")
	return r
}

// preparationState is what a preparation ended as, on every row that shows it.
func (f *workItemRunnerFixture) preparationState(t *testing.T, r preparedRun) string {
	t.Helper()
	var run models.Run
	if err := f.db.First(&run, "id = ?", r.run.ID).Error; err != nil {
		t.Fatal(err)
	}
	cv, p := f.version(t, r.cv.ID), f.preparations(t, r.cv.ID)[0]
	return fmt.Sprintf("run %s %q, version %s %q, preparation %s %q", run.Status, run.ErrorMessage, cv.Status, cv.ErrorMessage, p.Status, p.ErrorMessage)
}

const waitingState = `run pending "", version fetching "", preparation running ""`

var networkUnits = []preparation.Unit{
	{Name: "network", Directory: "cdktf.out/stacks/network"},
	{Name: "app", Directory: "cdktf.out/stacks/app", DependsOn: []string{"network"}},
}

func encodedUnits(t *testing.T, units []preparation.Unit) string {
	t.Helper()
	raw, err := runnercontract.PreparationResult{Units: units}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The prepared archive becomes the version's own under a new key, with the units and the end of the
// preparation (D2). A second upload, and a failure reported after the first, change nothing.
func TestPreparationUpload(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	before := f.objects(t)
	archive := preparedArchive(t, "main.ts", "cdktf.out/stacks/network/cdk.tf.json", "./cdktf.out/stacks/app/cdk.tf.json")

	if rec := f.uploadPrepared(t, r.item.ID, archive, encodedUnits(t, networkUnits)); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	cv, p := f.version(t, r.cv.ID), f.preparations(t, r.cv.ID)[0]
	const done = `run pending "", version uploaded "", preparation completed ""`
	if got := f.preparationState(t, r); got != done {
		t.Fatalf("got %s, want %s", got, done)
	}
	stored, err := f.store.Get(t.Context(), cv.ArchiveKey)
	if err != nil || !bytes.Equal(stored, archive) {
		t.Errorf("the version's archive %q holds %d bytes, %v; want the prepared %d", cv.ArchiveKey, len(stored), err, len(archive))
	}
	if cv.ArchiveKey == p.SourceArchiveKey || p.FinishedAt == nil || fmt.Sprint(p.Units) != fmt.Sprint(networkUnits) {
		t.Errorf("archive key %q beside source %q, units %v", cv.ArchiveKey, p.SourceArchiveKey, p.Units)
	}

	if rec := f.uploadPrepared(t, r.item.ID, archive, ""); rec.Code != http.StatusConflict {
		t.Errorf("a repeated upload: %d %s, want 409", rec.Code, rec.Body.String())
	}
	if got := len(f.objects(t)); got != len(before)+1 {
		t.Errorf("%d objects, want the %d before and the prepared archive", got, len(before))
	}
	f.finishPreparation(t, r.item.ID, JobCompleteRequest{Status: "failed", ErrorMessage: "lost the answer"})
	if got := f.preparationState(t, r); got != done {
		t.Errorf("after a late failure: %s, want %s", got, done)
	}
}

// Prepared files over a slow connection take longer than the server's ordinary deadlines.
func TestPreparationUploadOverASlowConnection(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	archive := preparedArchive(t, "cdktf.out/stacks/network/cdk.tf.json", "cdktf.out/stacks/app/cdk.tf.json")
	result := encodedUnits(t, networkUnits)
	data := append(archive, result...)
	body := uploadChunks{source: bytes.NewReader(data), chunk: (len(data) + 1) / 2, interval: 400 * time.Millisecond}
	code, answer := runnerUploadOverHTTP(t, f.r, "/api/v2/runner/jobs/"+r.item.ID+"/snapshot", "wp", body,
		map[string]string{runnercontract.HeaderPreparationResultSize: strconv.Itoa(len(result))})
	if code != http.StatusOK {
		t.Fatalf("upload: %d %s", code, answer)
	}
	const done = `run pending "", version uploaded "", preparation completed ""`
	if got := f.preparationState(t, r); got != done {
		t.Fatalf("got %s, want %s", got, done)
	}
}

// linkedArchive is a prepared archive whose one entry under the unit's directory is a link.
func linkedArchive(t *testing.T, kind byte, name string) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	if err := archive.WriteHeader(&tar.Header{Name: name, Typeflag: kind, Linkname: "main.tf", Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []interface{ Close() error }{archive, zipped} {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

// What the command wrote is not trusted: it is refused before anything is stored, and the first
// refusal of its content ends the preparation, so that it cannot be sent again and again.
func TestPreparationUploadRefused(t *testing.T) {
	archive := preparedArchive(t, "cdktf.out/stacks/network/cdk.tf.json", "cdktf.out/stacks/app")
	units := encodedUnits(t, networkUnits)
	app := `{"units":[{"name":"app","directory":"stacks/app"}]}`
	for _, tc := range []struct {
		name    string
		archive []byte
		result  string
		mutate  func(*http.Request)
		want    int
		// reason is why the preparation failed; empty means it still waits.
		reason string
	}{
		{name: "a unit directory that is a file of the archive", archive: archive, result: units, want: http.StatusUnprocessableEntity, reason: "not in the prepared files"},
		{name: "a unit directory that only a link names", archive: linkedArchive(t, tar.TypeSymlink, "stacks/app/x"), result: app, want: http.StatusUnprocessableEntity, reason: "not in the prepared files"},
		{name: "a unit directory that is a hard link", archive: linkedArchive(t, tar.TypeLink, "stacks/app/x"), result: app, want: http.StatusUnprocessableEntity, reason: "hard link"},
		{name: "a unit outside the repository", archive: archive, result: `{"units":[{"name":"a","directory":"../x"}]}`, want: http.StatusUnprocessableEntity, reason: "directory"},
		{name: "no archive that can be read", archive: []byte("text"), result: units, want: http.StatusUnprocessableEntity, reason: "reading the prepared archive"},
		{name: "no archive that can be read, without units", archive: []byte("text"), want: http.StatusUnprocessableEntity, reason: "reading the prepared archive"},
		{name: "an archive cut off, without units", archive: archive[:len(archive)/2], want: http.StatusUnprocessableEntity, reason: "reading the prepared archive"},
		{name: "an archive over its limit", archive: archive, want: http.StatusRequestEntityTooLarge, reason: "exceed the size limit", mutate: func(req *http.Request) {
			req.ContentLength = runnercontract.MaxSnapshotBytes + 1
		}},
		{name: "no archive", result: units, want: http.StatusBadRequest, reason: "no prepared files"},
		{name: "a result over its limit", archive: archive, want: http.StatusBadRequest, mutate: func(req *http.Request) {
			req.Header.Set(runnercontract.HeaderPreparationResultSize, strconv.Itoa(runnercontract.MaxPreparationResultBytes+1))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			r := f.claimedPreparation(t)
			before := f.objects(t)
			var mutate []func(*http.Request)
			if tc.mutate != nil {
				mutate = append(mutate, tc.mutate)
			}
			if rec := f.uploadPrepared(t, r.item.ID, tc.archive, tc.result, mutate...); rec.Code != tc.want {
				t.Errorf("%d %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			if got := f.objects(t); len(got) != len(before) {
				t.Errorf("a refused upload left an object: %v", got)
			}
			got := f.preparationState(t, r)
			if tc.reason == "" {
				if got != waitingState {
					t.Errorf("got %s, want %s", got, waitingState)
				}
				return
			}
			if !strings.HasPrefix(got, `run errored "preparing the configuration failed: `) || !strings.Contains(got, tc.reason) {
				t.Errorf("got %s, want the run failed with %q", got, tc.reason)
			}
			if rec := f.uploadPrepared(t, r.item.ID, preparedArchive(t, "main.tf"), ""); rec.Code != http.StatusConflict {
				t.Errorf("an upload after the refusal: %d %s, want 409", rec.Code, rec.Body.String())
			}
		})
	}
}

// peakHeap runs fn and returns how far the heap grew above what it held before, at its highest.
func peakHeap(fn func()) uint64 {
	runtime.GC()
	var start, now runtime.MemStats
	runtime.ReadMemStats(&start)
	done, peak := make(chan struct{}), make(chan uint64)
	go func() {
		var highest uint64
		for {
			runtime.ReadMemStats(&now)
			highest = max(highest, now.HeapAlloc)
			select {
			case <-done:
				peak <- highest
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	fn()
	close(done)
	return max(<-peak, start.HeapAlloc) - start.HeapAlloc
}

// A compressed bomb is refused at once, without unpacking what it claims to hold.
func TestPreparationUploadOfACompressedBomb(t *testing.T) {
	const unpacked = 2 << 30
	var bomb bytes.Buffer
	zipped := gzip.NewWriter(&bomb)
	archive := tar.NewWriter(zipped)
	if err := archive.WriteHeader(&tar.Header{Name: "stacks/app/zero", Typeflag: tar.TypeReg, Mode: 0o600, Size: unpacked}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(archive, zeros{}, unpacked); err != nil {
		t.Fatal(err)
	}
	for _, c := range []interface{ Close() error }{archive, zipped} {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	var code int
	started := time.Now()
	grew := peakHeap(func() {
		code = f.uploadPrepared(t, r.item.ID, bomb.Bytes(), `{"units":[{"name":"a","directory":"missing"}]}`).Code
	})
	took := time.Since(started)
	t.Logf("a %d byte bomb of %d bytes: %v, peak heap +%d bytes", bomb.Len(), int64(unpacked), took, grew)
	if code != http.StatusUnprocessableEntity {
		t.Errorf("%d, want 422", code)
	}
	if got := f.preparationState(t, r); !strings.Contains(got, "unpack to more than") {
		t.Errorf("got %s, want the limit of what it unpacks", got)
	}
	if took > 2*time.Second || grew > 64<<20 {
		t.Errorf("took %v and %d bytes, want under 2s and 64 MiB", took, grew)
	}
}

// Several uploads at once: one of a work item, a small number of an organization, and their bytes are
// on disk, not in memory.
func TestPreparationUploadsAtOnce(t *testing.T) {
	const size = 256 << 20
	f := setupWorkItemRunner(t)
	f.h.SetRegistryPublishLimiter(NewRegistryPublishLimiter())
	items := []string{f.claimedPreparation(t).item.ID}
	keys := []string{"wp", "wp1", "wp2"}
	for i := range 2 {
		r := f.preparedRun(t, &models.PreparationSettings{Tool: "cdk-terrain"}, typescriptManifest(t))
		f.claim(t, "a2", r.item.ID, keys[i+1])
		items = append(items, r.item.ID)
	}
	upload := func(item int, body io.Reader) int {
		id := items[item]
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+id+"/snapshot", body)
		req.Header.Set("X-Test-Key", keys[item])
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		// A body nothing read any further is closed, so that its writer ends.
		if pipe, ok := body.(*io.PipeReader); ok {
			_ = pipe.Close()
		}
		return rec.Code
	}
	// held is a body that stays open until release, after its first bytes were read.
	held := func(bytes int64) (io.Reader, chan struct{}, func()) {
		pr, pw := io.Pipe()
		reading := make(chan struct{})
		release := make(chan struct{})
		go func() {
			_, _ = pw.Write([]byte{0x1f})
			close(reading)
			_, _ = io.CopyN(pw, zeros{}, bytes)
			<-release
			_ = pw.Close()
		}()
		return pr, reading, func() { close(release) }
	}

	var codes [2]int
	var wg sync.WaitGroup
	var releases []func()
	grew := peakHeap(func() {
		for i := range codes {
			body, reading, release := held(size)
			releases = append(releases, release)
			wg.Go(func() { codes[i] = upload(i, body) })
			<-reading
		}
		if code := upload(0, strings.NewReader("x")); code != http.StatusServiceUnavailable {
			t.Errorf("a second upload of one work item: %d, want 503", code)
		}
		if code := upload(2, strings.NewReader("x")); code != http.StatusServiceUnavailable {
			t.Errorf("a third upload of one organization: %d, want 503", code)
		}
		for _, release := range releases {
			release()
		}
		wg.Wait()
	})
	t.Logf("2 uploads of %d bytes at once: peak heap +%d bytes", size, grew)
	if codes != [2]int{http.StatusUnprocessableEntity, http.StatusUnprocessableEntity} {
		t.Errorf("the two uploads answered %v, want 422", codes)
	}
	if grew > 64<<20 {
		t.Errorf("peak heap +%d bytes, want under 64 MiB", grew)
	}
}

// zeros reads as zero bytes without end.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// An item whose run has ended delivers nothing (D6).
func TestPreparationUploadOfAnEndedRun(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	before := f.objects(t)
	f.endRun(t, r.run, models.RunStatusCancelled)
	if rec := f.uploadPrepared(t, r.item.ID, preparedArchive(t, "main.tf"), ""); rec.Code != http.StatusConflict {
		t.Errorf("%d %s, want 409", rec.Code, rec.Body.String())
	}
	if got := f.objects(t); len(got) != len(before) {
		t.Errorf("an object was stored: %v", got)
	}
	if cv := f.version(t, r.cv.ID); cv.Status != models.ConfigurationVersionStatusFetching {
		t.Errorf("version %s", cv.Status)
	}
}

// A failed item ends the preparation, the version and the run with the reason, as a failed capture
// does (D6, AC-04).
func TestPreparationFailure(t *testing.T) {
	pullMessage := (&models.ImagePull{Image: "registry.example.test/node:26-alpine", Reason: "not found"}).Message(true)
	for _, tc := range []struct {
		name   string
		report JobCompleteRequest
		reason string
	}{
		{
			name: "the command failed", report: JobCompleteRequest{Status: "failed", ErrorMessage: "the command exited with code 2"},
			reason: "preparing the configuration failed: the command exited with code 2",
		},
		{
			name: "completed without an upload", report: JobCompleteRequest{Status: "completed"},
			reason: "preparing the configuration failed: the work item completed without uploading the prepared files",
		},
		{
			name: "the image could not be pulled", report: JobCompleteRequest{
				Status:    "failed",
				ImagePull: &models.ImagePull{Image: "registry.example.test/node:26-alpine", Reason: "not found"},
			},
			reason: "preparing the configuration failed: " + pullMessage,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			r := f.claimedPreparation(t)
			var headers []func(*http.Request)
			if tc.report.ImagePull != nil {
				headers = append(headers, f.asLauncherA2(t))
			}
			f.finishPreparation(t, r.item.ID, tc.report, headers...)
			want := fmt.Sprintf("run errored %q, version errored %q, preparation failed %q", tc.reason, tc.reason, tc.reason)
			if got := f.preparationState(t, r); got != want {
				t.Errorf("got %s\nwant %s", got, want)
			}
			var run models.Run
			if err := f.db.First(&run, "id = ?", r.run.ID).Error; err != nil {
				t.Fatal(err)
			}
			pulled := run.Placement.Identity != nil && run.Placement.Identity.ImagePull != nil && run.Placement.Identity.ImagePull.Failed
			if pulled != (tc.report.ImagePull != nil) {
				t.Errorf("the run records a failed image pull: %t", pulled)
			}
		})
	}
}

func TestPreparationReattachmentAfterUploadKeepsTheResult(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	archive := preparedArchive(t, "main.ts", "cdktf.out/stacks/network/cdk.tf.json", "./cdktf.out/stacks/app/cdk.tf.json")
	if rec := f.uploadPrepared(t, r.item.ID, archive, encodedUnits(t, networkUnits)); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	item := f.reload(t, r.item.ID)
	path := "/api/v2/runner/jobs/" + item.ID + "/token"
	request := runnercontract.JobTokenRequest{Attempt: item.Attempt, Placed: true}
	rec := runnerDo(t, f.r, "a2", http.MethodPost, path, request)
	if code := errorCode(t, rec.Body.Bytes()); rec.Code != http.StatusConflict || code != runnercontract.ErrorCodeJobTokenRefused {
		t.Errorf("before stop = %d %q, want 409 job-token-refused", rec.Code, code)
	}
	request.Stopped = true
	rec = runnerDo(t, f.r, "a2", http.MethodPost, path, request)
	if code := errorCode(t, rec.Body.Bytes()); rec.Code != http.StatusForbidden || code != runnercontract.ErrorCodeJobTerminal {
		t.Errorf("after stop = %d %q, want 403 job-terminal", rec.Code, code)
	}
	if item := f.reload(t, item.ID); !item.Finished() {
		t.Errorf("stopped work item is still %s", item.Status)
	}
	const want = `run pending "", version uploaded "", preparation completed ""`
	if got := f.preparationState(t, r); got != want {
		t.Errorf("after stop got %s, want %s", got, want)
	}
}
