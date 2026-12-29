// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The AC-01 proofs for named error cases (#1171): exact numbers, a copy usable until teardown,
// and a failing case leaving nothing behind.

// TestErrorCaseKeepsExactNumbers: a body holding a number beyond float64 precision is written
// with its exact text, and a committed file holding a neighbouring number does not compare
// equal.
func TestErrorCaseKeepsExactNumbers(t *testing.T) {
	ec := validCase("POST /api/v2/ansible/inventories/:id/hosts", "exact-number")
	body := `{"errors":[{"status":"409","title":"Conflict","meta":{"count":9007199254740993}}]}`
	_, data, err := checkCaseResponse(ec, 409, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "9007199254740993") {
		t.Fatalf("the written file lost the exact number:\n%s", data)
	}
	name := errorcases.CaseFileName("POST", "/api/v2/ansible/inventories/:id/hosts", "exact-number")
	committed := strings.Replace(string(data), "9007199254740993", "9007199254740992", 1)
	err = compareCase(ec, name, []byte(committed), data, stubListed)
	if err == nil || !strings.Contains(err.Error(), "the body differs") {
		t.Fatalf("compare against 9007199254740992: %v, want the body to differ", err)
	}
	if err := compareCase(ec, name, data, data, stubListed); err != nil {
		t.Fatalf("compare against itself: %v", err)
	}
}

// TestErrorCaseCopyUsableUntilTeardown: a case's preparation and cleanup can query its copy.
func TestErrorCaseCopyUsableUntilTeardown(t *testing.T) {
	r := bareRecorder(t)
	r.store = storagetest.NewMemory()
	r.startDrops()
	t.Cleanup(r.finishDrops)
	world := &slotWorld{r: r}
	ec := errorCase{
		route: "GET /health", name: "usable", summary: "s", status: 200,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			if err := w.db.Exec("CREATE TABLE case_marker (v int)").Error; err != nil {
				t.Fatalf("prepare cannot use its copy: %v", err)
			}
			if err := w.db.Exec("INSERT INTO case_marker VALUES (7)").Error; err != nil {
				t.Fatalf("prepare cannot write its copy: %v", err)
			}
			t.Cleanup(func() {
				var v int
				if err := w.db.Raw("SELECT v FROM case_marker").Scan(&v).Error; err != nil || v != 7 {
					t.Errorf("case cleanup read %d, %v from its copy", v, err)
				}
			})
			return httptest.NewRequest(http.MethodGet, "/health", nil)
		},
	}
	t.Run("case", func(t *testing.T) {
		if _, _, err := world.sendCase(t, ec); err != nil {
			t.Fatal(err)
		}
	})
	r.finishDrops()
	if left := copiesLeft(t, r); len(left) != 0 {
		t.Errorf("copies left behind: %v", left)
	}
}

const (
	envCaseCleanupChild  = "GOLDEN_CASE_CLEANUP_CHILD"
	envCaseCleanupReport = "GOLDEN_CASE_CLEANUP_REPORT"
	deliberateFailure    = "reached the deliberate failure"
)

// caseCleanupReport is what the subprocess says it created, so the parent can look for it.
type caseCleanupReport struct {
	Copy    string `json:"copy"`
	User    string `json:"user"`
	Object  string `json:"object"`
	Reached string `json:"reached"`
}

// TestGoldenCaseCleanupChild runs only as the subprocess of TestGoldenCaseCleanup: one named
// case whose preparation creates a copy, a user and a bucket object, reports them, and then
// either fails (mode fail) or returns no request (mode nil).
func TestGoldenCaseCleanupChild(t *testing.T) {
	mode := os.Getenv(envCaseCleanupChild)
	if mode == "" {
		t.Skip("runs only as the subprocess of TestGoldenCaseCleanup")
	}
	reportPath := os.Getenv(envCaseCleanupReport)
	const route = "POST /api/v2/ansible/inventories/:id/hosts"
	ec := errorCase{
		route: route, name: "cleanup-" + mode, summary: "A case that leaves resources.", status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			var rep caseCleanupReport
			if err := w.db.Raw("SELECT current_database()").Scan(&rep.Copy).Error; err != nil {
				t.Fatalf("read the copy's name: %v", err)
			}
			rep.User = w.newUser(true).Username
			rep.Object = fmt.Sprintf("golden-case-cleanup/%s/%d", w.rec.runID, time.Now().UnixNano())
			if err := w.rec.store.Put(context.Background(), rep.Object, []byte("x")); err != nil {
				t.Fatalf("store an object: %v", err)
			}
			rep.Reached = deliberateFailure
			raw, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(reportPath, raw, 0o600); err != nil {
				t.Fatalf("write the report: %v", err)
			}
			if mode == "fail" {
				t.Fatalf("the deliberate failure after creating its resources")
			}
			return nil
		},
	}
	err := recordWrites(t, &slotWorld{}, recordConfig{
		named: map[string]namedWrite{}, cases: []errorCase{ec}, listed: goldenListed(t),
		only: "^" + regexp.QuoteMeta(route) + "$", seed: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestGoldenCaseCleanup re-runs the test binary with one failing case, once failing in its
// preparation and once returning no request, and checks that the copy, the user and the
// bucket object the subprocess reports are gone.
func TestGoldenCaseCleanup(t *testing.T) {
	if os.Getenv(envWritePhase) == "" {
		t.Skip(writePhaseSkipHelp)
	}
	if os.Getenv(envCaseCleanupChild) != "" {
		t.Skip("the parent does not run inside its own subprocess")
	}
	for _, mode := range []string{"fail", "nil"} {
		t.Run(mode, func(t *testing.T) {
			reportPath := filepath.Join(t.TempDir(), "report.json")
			cmd := exec.Command(os.Args[0], "-test.run=^TestGoldenCaseCleanupChild$", "-test.count=1", "-test.v") //nolint:gosec // this test binary
			cmd.Env = append(os.Environ(), envCaseCleanupChild+"="+mode, envCaseCleanupReport+"="+reportPath)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("the subprocess did not fail: %v\n%s", err, tail(out))
			}
			if strings.Contains(string(out), "panic:") {
				t.Fatalf("the subprocess panicked:\n%s", tail(out))
			}
			want := "prepare returned no request"
			if mode == "fail" {
				want = "the deliberate failure after creating its resources"
			}
			if !strings.Contains(string(out), want) {
				t.Fatalf("the subprocess output does not show %q:\n%s", want, tail(out))
			}
			raw, err := os.ReadFile(reportPath) //nolint:gosec // a file this test created
			if err != nil {
				t.Fatalf("the subprocess wrote no report: %v\n%s", err, tail(out))
			}
			var rep caseCleanupReport
			if err := json.Unmarshal(raw, &rep); err != nil || rep.Reached != deliberateFailure || rep.Copy == "" || rep.User == "" || rep.Object == "" {
				t.Fatalf("report %s (%v) does not name its resources", raw, err)
			}
			assertCopyGone(t, rep.Copy)
			assertUserGone(t, rep.User)
			assertObjectGone(t, rep.Object)
		})
	}
}

func tail(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 40 {
		lines = lines[len(lines)-40:]
	}
	return strings.Join(lines, "\n")
}

func assertCopyGone(t *testing.T, name string) {
	t.Helper()
	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/postgres"
	admin, err := dbtest.Open(t, u.String(), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	if err := admin.Raw("SELECT count(*) FROM pg_database WHERE datname = ?", name).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("the case's copy %s is still there", name)
	}
}

func assertUserGone(t *testing.T, username string) {
	t.Helper()
	id, err := writeIdentityFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	found, err := newOwnerClient(id).searchPrefix(context.Background(), username)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 {
		t.Errorf("the case's user %s is still at the identity provider", username)
	}
}

func assertObjectGone(t *testing.T, key string) {
	t.Helper()
	settings := writeSettingsFromEnv()
	settings.applyToEnv(t)
	store, err := storage.NewClient(context.Background(), storage.ConfigFromEnv())
	if err != nil || store == nil {
		t.Fatalf("open the slot's bucket: %v", err)
	}
	objects, err := store.List(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 0 {
		t.Errorf("the case's bucket object %s is still there", key)
	}
}
