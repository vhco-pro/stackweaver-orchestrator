// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Golden response harness (#755, Phase 1).
//
// This is a before-and-after photo of the API. It drives every route the router registers
// against a freshly seeded database, records the status and body of each response, and
// compares them to committed fixtures. Its whole purpose is to make the typed-response
// migration safe: 2278 of 2321 response sites currently build anonymous gin.H maps, and
// converting them to Go structs must not change what any client receives.
//
// Two properties matter more than convenience here:
//
//   - **Nothing is silently skipped.** Every registered route is either covered by a fixture
//     or named in goldenExclusions with a reason, and TestGoldenCoverage fails when a route
//     is neither. A route quietly missing from the fixtures would refactor with no safety
//     net while the suite still reported green, which is the exact failure this exists to
//     prevent.
//   - **Comparison is on parsed values, not bytes.** encoding/json sorts map keys but
//     marshals struct fields in declaration order, so replacing a map with a struct
//     necessarily reorders keys. Byte equality is therefore unachievable by construction;
//     deep equality after normalisation pins every key, value, type and null while letting
//     order move. See the spec for why that is safe (no test or client string-matches a
//     response body).
//
// The database is a throwaway, created and dropped by this test, never $TEST_DATABASE_URL
// itself - that URL points at a development database with no backup.
//
//	go test -tags integration ./internal/api/v2/routes/ -run TestGolden
//	go test -tags integration ./internal/api/v2/routes/ -run TestGolden -args -update

//go:build integration
// +build integration

package routes_test

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	ginjson "github.com/gin-gonic/gin/codec/json"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/routes"
	v2handlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	ansibleHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/profile"
	"github.com/michielvha/stackweaver/backend/internal/services/sessions"
	"github.com/michielvha/stackweaver/backend/internal/services/totp"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden fixtures from the current responses")

const goldenDir = "testdata/golden"

// goldenSeedInstant anchors the seeded history. It is a constant rather than a computed value
// on purpose: the whole point is that it does not move.
const goldenSeedInstant = "2026-09-01T12:00:00Z"

const (
	goldenWorkspaceList       = "GET /api/v2/organizations/:name/workspaces"
	goldenWorkspaceTags       = "GET /api/v2/organizations/:name/workspace-tag-values"
	goldenWorkspaceTagKey     = "golden-fleet-tag"
	goldenWorkspaceCountQuery = "q=golden-unmatched-workspace&status-group-counts=true"
)

// goldenExclusions names every route deliberately not covered by a fixture, with the reason.
// This list is the spec's "gaps are named" rule made executable: TestGoldenCoverage fails on
// any registered route that is neither covered nor listed here, so a gap cannot open silently.
//
// Keep each entry justified. An entry that is merely inconvenient to fixture is a hole in the
// safety net for the typed-response migration.
var goldenExclusions = map[string]string{
	// Long-poll / streaming endpoints: the response is a stream whose content depends on
	// runner activity, so there is no stable body to record.
	// Reads through the Redis log buffer and object storage. The harness stands up neither, so
	// the handler dereferences a dependency production always wires and there is no
	// representative body to record.
	// Recording this would embed a second copy of the 557 KB OpenAPI document in the fixtures,
	// and every regeneration of the spec would then churn a fixture that adds nothing: the
	// document is already committed, diffable and gated by its own drift check.
	"GET /openapi/stable.json": "serves the committed OpenAPI document, which has its own drift check",
	// The client catalogue (#1218) is generated from these fixtures, so recording it would make
	// every regeneration change a fixture; openapi-gen -check gates it like the document.
	"GET /openapi/catalogue.json": "serves the committed client catalogue, which has its own drift check",

	// DEV_INSECURE_KEY auto-generates an ephemeral RSA key pair per process, so the published
	// modulus is different on every run. There is no stable body to record and nothing to
	// normalise - the key material is opaque base64.
	"GET /.well-known/jwks": "publishes an ephemeral per-process RSA key; the modulus differs every run",

	// Terminal state mutations on seeded data: recording these would destroy the fixture set
	// mid-run and make every later route's response depend on test ordering.
	"DELETE /api/v2/organizations/:name": "destroys the seeded organization the rest of the fixtures depend on",
}

// timeSensitiveRoutes aggregate over calendar windows or live status, so their numbers move with
// the wall clock. Their shape is pinned; their numbers are not.
//
// This was found the hard way. The fixtures were first recorded and re-verified within a few
// hours, which hid it entirely; a day later ten endpoints reported spurious diffs
// (completed_terraform_runs_this_month 5 -> 3, errored_workspaces 2 -> 0) with no code change
// behind them - the flaky-test failure mode the harness exists to avoid.
//
// Pinning the SEED clock was the obvious fix and it is done (goldenSeedInstant), which removed
// the daily component: the dataset is now byte-reproducible for a given --seed and --now. It is
// NOT sufficient, and that was measured rather than assumed. Moving the anchor from September to
// June changed completed_terraform_runs_this_month from 1 to 0, because these handlers evaluate
// "this month" against the SERVER's clock, not against the data. The harness drives the router
// in-process over HTTP and has no way to pin that.
//
// So the numbers are normalised away for these routes while every key, nesting level, type and
// null is still pinned - which is the property a representational refactor can actually break.
// Removing this list entirely would need the handlers to take an injectable clock, which is a
// change to production code for a test's benefit and is not obviously worth it. The three
// upcoming-runs routes (the single read, the list form and the preview) are the recorded exception:
// which clock changes they answer is counted from now and no parameter can pin it, so without a
// pinned clock the API reference could not describe their clock-change entries or a moved run.
// They read a clock the harness pins (seedUpcomingRecording); production reads the wall clock.
//
// Blanking numbers alone turned out to be incomplete for the same reason, one layer down. The
// dashboard series can label entries with a calendar date, which is a string, so blankNumbers
// would leave it pinned and the fixture would fail on the next calendar day. Whole-string dates
// are therefore blanked too, and only whole-string ones.
//
// Blanking fixes value drift but not membership drift, and the analytics routes proved it. Their
// seeded executions carry names like "baseline-compliance - 2026-08-23 11:01", which are stable,
// but the handler's default window is the 30 days ending at the server's now, so the pinned
// history slid out of it a day at a time and the fixtures failed from 2026-09-22 with rows missing
// (#821). Those routes accept an explicit window, so goldenQueries pins it to goldenSeedInstant
// and they are no longer listed here: their numbers are pinned too. Prefer that fix for any route
// that takes its time bounds as parameters.
var timeSensitiveRoutes = map[string]string{
	"GET /api/v2/dashboard/stats":                        "counts runs and jobs per calendar month",
	"GET /api/v2/dashboard/operations":                   "counts live operations by status",
	"GET /api/v2/organizations/:name/ansible/jobs":       "job status depends on elapsed time",
	"GET /api/v2/organizations/:name/ansible/jobs/queue": "queue contents depend on elapsed time",
	"GET /api/v2/ansible/jobs/:id":                       "job status depends on elapsed time",
	"GET /api/v2/organizations/:name/runs":               "run status depends on elapsed time",
	"GET /api/v2/organizations/:name/workspaces":         "carries each workspace's latest-run status",
	"GET /api/v2/workspaces/:id/runs":                    "run status depends on elapsed time",
}

// goldenQueries pins the query string of routes whose time bounds are request parameters, so the
// window is a function of the seed rather than of the wall clock. The analytics handlers derive
// since (30 days back) and the previous comparison period from until, so pinning until alone
// fixes membership, ordering, daily buckets and the previous-period block.
var goldenQueries = map[string]string{
	// The admin users listing is a lookup (#132, decision 8): without a lookup parameter it
	// answers 400, so the fixture records the administrators' lookup.
	"GET /api/v2/admin/users":                              "filter%5Badmin%5D=true",
	"GET /api/v2/organizations/:name/analytics":            "until=" + goldenSeedInstant,
	"GET /api/v2/organizations/:name/analytics/executions": "until=" + goldenSeedInstant,
	"GET /api/v2/organizations/:name/usage":                "month=" + goldenUsageMonth,
	"GET /api/v2/admin/organizations/:name/usage":          "month=" + goldenUsageMonth,
	"GET /api/v2/admin/usage-organizations":                "q=demo",
	goldenWorkspaceTags:                                    "q=" + goldenWorkspaceTagKey,
	// The upcoming-runs list form answers the schedules it is asked for, and the preview needs
	// the timing to preview; a ":param" in a query is resolved like a path parameter. The three
	// upcoming routes count from a clock the harness pins (seedUpcomingRecording), and the single
	// read and the list form read its recording schedules (goldenParamOverrides, goldenVariants).
	// The preview starts on the Brussels spring change of 2027, so it has a moved run with its slot
	// and the clock changes from the pinned now to that run.
	"GET /api/v2/organizations/:name/ansible/schedules/upcoming-runs": "filter%5Bschedule-id%5D=:schedule_id",
	"GET /api/v2/organizations/:name/ansible/schedules/preview":       "cron-expression=30+2+%2A+%2A+%2A&timezone=Europe%2FBrussels&start-date-time=2027-03-27T00%3A00%3A00Z&count=3",
}

// goldenQueryParam is a path parameter named in a golden query string.
var goldenQueryParam = regexp.MustCompile(`:([a-z_]+)`)

// goldenParamOverrides resolves a route's parameters to named parameters other than their own, in
// its path and its golden query: the upcoming-runs reads record a recording schedule rather than
// the first seeded one (seedUpcomingRecording).
var goldenParamOverrides = map[string]map[string]string{
	"GET /api/v2/admin/organizations/:name/usage":                     {"name": "organization_id"},
	"GET /api/v2/ansible/schedules/:schedule_id/upcoming-runs":        {"schedule_id": "recording_moved_schedule_id"},
	"GET /api/v2/organizations/:name/ansible/schedules/upcoming-runs": {"schedule_id": "recording_moved_schedule_id"},
	// Only the routes that read the connection from the database: the repository reads would ask
	// its provider, so they keep their not-found path.
	"GET /api/v2/vcs-connections/:id":             {"id": "recording_vcs_connection_id"},
	"GET /api/v2/vcs-connections/:id/health":      {"id": "recording_vcs_connection_id"},
	"GET /api/v2/vcs-connections/:id/poll-states": {"id": "recording_vcs_connection_id"},
}

// goldenVariants records a route again with other parameter overrides, for members the main
// recording's row cannot show. Each variant's body is kept in the fixture beside the main body and
// compared like it; the OpenAPI generator merges them into the operation's schema. One row cannot
// be both: a stored zone that no longer loads reads as UTC, which has no clock changes, and the
// list form answers one id per request here, because normalise writes every id key as <uuid>.
var goldenVariants = map[string][]map[string]string{
	"GET /api/v2/runs/:id/provider-lock": {{"id": "recording_unknown_provider_coverage_run_id"}},
	// The schedule resource's optional members appear only on schedules in particular states
	// (seedScheduleStates): a window, a failed run in the last 24 hours, a playbook sync with its
	// work item, a workflow with its failed run, one whose launch was refused, one whose runs are
	// withheld, a VCS inventory sync with its refusal, and an inventory source.
	"GET /api/v2/ansible/schedules/:schedule_id": {
		{"schedule_id": "recording_history_schedule_id"},
		{"schedule_id": "recording_playbook_schedule_id"},
		{"schedule_id": "recording_workflow_schedule_id"},
		{"schedule_id": "recording_refused_workflow_schedule_id"},
		{"schedule_id": "recording_withheld_workflow_schedule_id"},
		{"schedule_id": "recording_vcs_inventory_schedule_id"},
		{"schedule_id": "recording_inventory_source_schedule_id"},
	},
	// The main recording's job has no inventory sync warning; the history schedule's job has one of
	// each kind. The last is a workflow step's.
	"GET /api/v2/ansible/jobs/:id": {{"id": "recording_history_job_id"}, {"id": "recording_step_job_id"}},
	// The seeded workflow run was launched directly; the workflow schedule started these, one when it
	// was due and one with Run now.
	"GET /api/v2/ansible/workflow-jobs/:id": {{"id": "recording_scheduled_workflow_job_id"}, {"id": "recording_run_now_workflow_job_id"}},
	// The main recording's inventory has no credential (seedInventoryCredential).
	"GET /api/v2/ansible/inventories/:id":                             {{"id": "recording_credential_inventory_id"}},
	"GET /api/v2/ansible/schedules/:schedule_id/upcoming-runs":        {{"schedule_id": "recording_removed_schedule_id"}},
	"GET /api/v2/organizations/:name/ansible/schedules/upcoming-runs": {{"schedule_id": "recording_removed_schedule_id"}},
}

// goldenErrorOverride changes how TestGoldenErrorEnvelope records one mutating route.
type goldenErrorOverride struct {
	// resolveParams fills the path parameters with seeded identifiers (buildPath) instead of
	// missingID, so the org wall resolves them and the request reaches the handler.
	resolveParams bool
	// body is the request body sent instead of "{}".
	body string
}

// goldenErrorOverrides names the routes whose error fixture is the HANDLER's own response.
//
// By default every path parameter of an error recording is missingID, and the harness
// authenticates with an API key. For that identity the org wall runs before any handler, fails
// to resolve the parameter and answers 404 "resource not found" itself, so the fixture pins
// the wall's envelope and says nothing about the handler behind it. That is how four Ansible
// handlers kept a flat {"error": "..."} body through #757: 183 of the 243 error fixtures were
// the wall's, and no fixture ever contained their output (#857).
//
// An entry here is safe only if the request cannot change anything, which is why the map is
// opt-in and short. Each of these five fails in the handler's bind step, before any write: a
// document without the required members for the three creates, and a body that is not an
// object for the two updates (an empty object binds cleanly on both update structs, so "{}"
// would perform an update). The routes that would mutate or enqueue with a valid identifier
// (the deletes, the schedule actions, the source sync) are deliberately not listed and keep
// the wall's 404, which is a true response for an API-key caller. Their handler errors are
// pinned by TestAnsibleErrorEnvelope in handlers/ansible, which mounts the handlers directly.
var goldenErrorOverrides = map[string]goldenErrorOverride{
	"POST /api/v2/organizations/:name/ansible/schedules":       {resolveParams: true, body: "{}"},
	"POST /api/v2/ansible/inventories/:id/sources":             {resolveParams: true, body: "{}"},
	"POST /api/v2/ansible/inventories/:id/actions/run-command": {resolveParams: true, body: "{}"},
	"PATCH /api/v2/ansible/schedules/:schedule_id":             {resolveParams: true, body: "[]"},
	"PATCH /api/v2/ansible/inventory-sources/:source_id":       {resolveParams: true, body: "[]"},
}

// calendarDateRe matches a value that is entirely a calendar date, the label form the
// analytics daily series uses. Anchored on both ends so a date inside a longer string is
// left alone.
var calendarDateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// blankTimeVarying replaces every number and every whole-string calendar date in a parsed
// value with a placeholder, leaving keys, nesting and nulls intact. A whole number becomes
// "<integer>" and any other "<number>", so the generated schema keeps the numeric type.
func blankTimeVarying(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = blankTimeVarying(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = blankTimeVarying(val)
		}
		return out
	case float64:
		// The placeholder keeps the one thing the value said that the document needs: whether
		// it was whole. openapi-gen types "<integer>" as integer and "<number>" as number.
		if t == float64(int64(t)) {
			return "<integer>"
		}
		return "<number>"
	case string:
		if calendarDateRe.MatchString(t) {
			return "<date>"
		}
		return t
	default:
		return v
	}
}

// --- throwaway database -----------------------------------------------------
//
// Modelled on cmd/demoseed/freshdb_test.go: the name is prefixed and UUID-suffixed so the
// DROP can never match anything a human cares about, and so concurrent runs cannot collide.

func goldenDB(t *testing.T) (*gorm.DB, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse TEST_DATABASE_URL: %v", err)
	}

	name := "golden_api_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")

	adminURL := *u
	adminURL.Path = "/postgres"
	admin, err := dbtest.Open(t, adminURL.String(), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connect admin db: %v", err)
	}
	if err := dbtest.CreateDatabase(admin, name, ""); err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}

	targetURL := *u
	targetURL.Path = "/" + name
	db, err := dbtest.Open(t, targetURL.String(), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connect %s: %v", name, err)
	}
	// MigrateAll creates uuid-ossp, as the API does on startup, and adds the audit tables and their
	// protection after AutoMigrate, so every golden case runs against the protected audit schema.
	if err := models.MigrateAll(db); err != nil {
		t.Fatalf("migrate %s: %v", name, err)
	} // The API records its encryption key when it migrates, and demoseed seeds under a recorded key only.
	// The harness runs both on the development key.
	if err := db.AutoMigrate(&models.EncryptionKey{}, &models.EncryptionKeyHolder{}); err != nil {
		t.Fatalf("create the encryption key tables of %s: %v", name, err)
	}
	ring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.RegisterEncryptionKeys(db, nil, ring); err != nil {
		t.Fatalf("record the encryption key of %s: %v", name, err)
	}

	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
		// Scoped to the single generated name, never an unqualified DROP.
		if err := admin.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %q (FORCE)", name)).Error; err != nil {
			t.Errorf("drop database %s: %v", name, err)
		}
		if sqlDB, err := admin.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})

	return db, name
}

// seedGolden fills the throwaway database using the real demoseed tool, so the fixtures
// exercise realistic data rather than a hand-built approximation that drifts from what the
// product actually stores. demoseed lives in package main, so it is invoked as a binary.
func seedGolden(t *testing.T, dbName string) {
	t.Helper()
	repoRoot, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	u, _ := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	pw, _ := u.User.Password()

	// --now pins the history anchor so the calendar buckets ("completed this month", "active")
	// fall the same way regardless of when the fixtures are recorded. With --seed alone the data
	// was reproducible in shape but not in those aggregates, and fixtures recorded one day
	// reported spurious diffs the next.
	cmd := exec.Command("go", "run", "./cmd/demoseed",
		"--org", "demo", "--days", "10", "--seed", "20260817", "--now", goldenSeedInstant)
	cmd.Dir = filepath.Join(repoRoot, "backend")
	cmd.Env = append(os.Environ(),
		"DATABASE_HOST="+u.Hostname(),
		"DATABASE_PORT="+u.Port(),
		"DATABASE_USER="+u.User.Username(),
		"DATABASE_PASSWORD="+pw,
		"DATABASE_NAME="+dbName,
		"DATABASE_SSLMODE=disable",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seed %s: %v\n%s", dbName, err, out)
	}
}

// goldenRunLog is the log the harness puts in the Redis log buffer for the seeded run, so the
// run log reads record a success (#1218): the client catalogue lists a read only when the
// harness has recorded it succeeding with an API token. The router reads the buffer first
// (RunHandlerV2.fetchPhaseLogs), so the harness needs no object storage for these reads.
const goldenRunLog = "Initializing the backend...\nNo changes. Your infrastructure matches the configuration.\n"

// seedGoldenRunLogs writes the plan and apply logs of a run into the log buffer the harness's
// router reads, on the same Redis configuration, and removes them when the test ends.
func seedGoldenRunLogs(t *testing.T, h *goldenHarness) {
	t.Helper()
	runID := h.families["runs"]
	if runID == "" {
		t.Fatal("the seed has no run to give a log to")
	}
	client := h.redis.Client()
	keys := []string{"run:logs:" + runID + ":plan", "run:logs:" + runID + ":apply"}
	t.Cleanup(func() {
		if err := client.Del(context.Background(), keys...).Err(); err != nil {
			t.Errorf("removing the seeded run logs: %v", err)
		}
	})
	for _, key := range keys {
		if err := client.Set(t.Context(), key, goldenRunLog, 0).Err(); err != nil {
			t.Fatalf("seed the run log %s: %v", key, err)
		}
	}
}

// seedGoldenActiveExecutions gives the dashboard and queue recordings live examples in the
// recorder's private database. The demo seeder itself only writes inert history.
func seedGoldenActiveExecutions(t *testing.T, db *gorm.DB) {
	t.Helper()
	var run models.Run
	if err := db.Where("status = ? AND operation = ?", models.RunStatusCancelled, models.RunOperationPlanOnly).
		Order("created_at DESC").First(&run).Error; err != nil {
		t.Fatalf("finding a run for the live operations recording: %v", err)
	}
	if err := db.Model(&run).Updates(map[string]any{
		"status": models.RunStatusPlanning, "completed_at": nil,
	}).Error; err != nil {
		t.Fatalf("setting the run to planning for the live operations recording: %v", err)
	}

	var jobs []models.AnsibleJob
	if err := db.Where("status = ? AND template_id IS NOT NULL", models.AnsibleJobStatusError).
		Order("created_at DESC").Limit(2).Find(&jobs).Error; err != nil {
		t.Fatalf("finding jobs for the queue recording: %v", err)
	}
	if len(jobs) != 2 {
		t.Fatalf("found %d jobs for the queue recording, want 2", len(jobs))
	}
	for _, job := range jobs {
		if err := db.Model(&job).Updates(map[string]any{
			"status": models.AnsibleJobStatusRunning, "finished_at": nil, "notified_finished_at": nil, "error_message": "",
		}).Error; err != nil {
			t.Fatalf("setting job %s to running for the queue recording: %v", job.ID, err)
		}
	}
}

// The schedules seedUpcomingRecording adds. Their names sort after every seeded schedule name,
// so :schedule_id still resolves to a seeded one.
const (
	upcomingMovedSchedule   = "zz-upcoming-moved"
	upcomingRemovedSchedule = "zz-upcoming-removed"
)

// seedUpcomingRecording pins the clock the upcoming-runs routes count from and adds the two
// schedules their recordings read, which together show every member the routes serve and the seed
// does not:
//
//   - zz-upcoming-moved runs at 02:30 in Europe/Brussels with a due cursor on the 2026 spring
//     change, so its first run is due and moved with its slot, and its clock changes list the
//     next change after the pinned now;
//   - zz-upcoming-removed has a stored zone that no longer loads, so it reads as UTC with
//     stored-timezone, and a due cursor of its own.
//
// The pinned clock is the one exception to the rule in timeSensitiveRoutes that handlers keep the
// wall clock: which clock changes these routes answer is counted from now, so no query parameter
// can pin them, and a recording in a zone that has clock changes would differ every half year.
func seedUpcomingRecording(t *testing.T, db *gorm.DB) {
	t.Helper()
	// The clock is pinned a few hours after the 2026 spring change, so a due cursor on that
	// change's moved run is the only run before now and the recordings stay short.
	pinned := time.Date(2026, time.March, 29, 12, 0, 0, 0, time.UTC)
	t.Cleanup(ansibleHandlers.SetUpcomingClock(func() time.Time { return pinned }))

	var first models.AnsibleSchedule
	if err := db.Order("name, id").First(&first).Error; err != nil {
		t.Fatalf("no seeded schedule to base the upcoming-runs recordings on: %v", err)
	}
	moved := time.Date(2026, time.March, 29, 1, 0, 0, 0, time.UTC) // 03:00 CEST, the 02:30 slot moved
	removedDue := pinned.Add(-10 * time.Hour)
	for _, s := range []models.AnsibleSchedule{
		{Name: upcomingMovedSchedule, CronExpression: "30 2 * * *", Timezone: "Europe/Brussels", NextRunAt: &moved},
		{Name: upcomingRemovedSchedule, CronExpression: "0 6 * * *", Timezone: "Europe/Removed", NextRunAt: &removedDue},
	} {
		s.OrganizationID, s.Type, s.JobTemplateID, s.Status = first.OrganizationID, first.Type, first.JobTemplateID, models.ScheduleStatusDisabled
		s.Description = "A schedule the upcoming-runs recordings read."
		if err := db.Create(&s).Error; err != nil {
			t.Fatalf("seed %s: %v", s.Name, err)
		}
	}
}

// seedImageCollections gives every seeded project a collection it takes from the job image (#1600),
// so the project recordings show what the list holds: an empty array would document no item type.
func seedImageCollections(t *testing.T, db *gorm.DB) {
	t.Helper()
	if err := db.Exec(`UPDATE projects SET ansible_image_collections = '["azure.azcollection"]'`).Error; err != nil {
		t.Fatalf("seed the projects' image collections: %v", err)
	}
}

// seedCaptureManifests gives the seeded inventory syncs what a file sync's clone records (#1628), so
// their recordings show both members.
func seedCaptureManifests(t *testing.T, db *gorm.DB) {
	t.Helper()
	if err := db.Exec(`UPDATE ansible_inventory_syncs SET capture_manifest = ?`,
		`{"submodules":[{"path":"group_vars","repository":"github.com/acme/vars","commit":"4f2c9e1a7b3d5e8f0a1b2c3d4e5f6a7b8c9d0e1f"}],"lfs_pointer_count":1}`).Error; err != nil {
		t.Fatalf("seed the inventory syncs' manifests: %v", err)
	}
}

// credentialInventory is the VCS inventory seedInventoryCredential adds.
const credentialInventory = "zz-vcs-with-credential"

// seedInventoryCredential adds a VCS inventory whose file sync uses a cloud credential (#1320), so the
// inventory recordings show the credential relationship with a value beside the seeded ones' null. It
// has no connection: the demo seed has none (unseededFamilies).
func seedInventoryCredential(t *testing.T, db *gorm.DB) {
	t.Helper()
	var first models.AnsibleInventory
	if err := db.Order("name, id").First(&first).Error; err != nil {
		t.Fatalf("no seeded inventory: %v", err)
	}
	credential := models.AnsibleCredential{
		OrganizationID: first.OrganizationID, ProjectID: first.ProjectID, Name: "zz-inventory-reader",
		Description: "Demo cloud credential; carries no secret material.", Type: models.CredentialTypeAWSAccessKey,
	}
	if err := db.Create(&credential).Error; err != nil {
		t.Fatalf("seed the inventory's credential: %v", err)
	}
	if err := db.Create(&models.AnsibleInventory{
		OrganizationID: first.OrganizationID, ProjectID: first.ProjectID, Name: credentialInventory, Type: models.InventoryTypeVCS,
		VCSRepository: "stackweaver-demo/inventories", VCSBranch: "main", InventoryPath: "aws/fleet.aws_ec2.yml", CredentialID: &credential.ID,
	}).Error; err != nil {
		t.Fatalf("seed the inventory with a credential: %v", err)
	}
}

// seedCredentialType adds a credential type with one injector of each kind and a credential of it (#991),
// so their recordings show both documents and the values filled. The secret is no sealed value: nothing
// opens it here.
func seedCredentialType(t *testing.T, db *gorm.DB) {
	t.Helper()
	var first models.AnsibleInventory
	if err := db.Order("name, id").First(&first).Error; err != nil {
		t.Fatalf("no seeded inventory: %v", err)
	}
	credentialType := models.AnsibleCredentialType{
		OrganizationID: first.OrganizationID, Name: "Monitoring service", Description: "An address, a token and a client certificate.",
		Inputs: datatypes.JSON(`{"fields":[{"id":"address","label":"Address","type":"string"},` +
			`{"id":"token","label":"Token","type":"string","secret":true},` +
			`{"id":"certificate","label":"Client certificate","type":"string","secret":true,"multiline":true}],"required":["address","token"]}`),
		Injectors: datatypes.JSON(`{"env":{"MONITORING_ADDRESS":"{{ address }}","MONITORING_CERTIFICATE":"{{ tower.filename }}"},` +
			`"extra_vars":{"monitoring_token":"{{ token }}"},"file":{"template":"{{ certificate }}"}}`),
	}
	if err := db.Create(&credentialType).Error; err != nil {
		t.Fatalf("seed the credential type: %v", err)
	}
	if err := db.Create(&models.AnsibleCredential{
		OrganizationID: first.OrganizationID, Name: "zz-monitoring", Description: "A credential of an organization's own type.",
		Type: models.CredentialTypeCustom, CredentialTypeID: &credentialType.ID,
		Inputs: datatypes.JSON(`{"address":"https://monitoring.example.test"}`), SecretInputs: models.JobSecretVars{"token": "not-sealed"},
	}).Error; err != nil {
		t.Fatalf("seed the custom credential: %v", err)
	}
}

// seedPlanAndAssessment gives the two value-free run reads of #1387 something to answer: a plan-only
// run with a stored plan and a scheduled drift check (an assessment) that found drift. Both runs sit
// on the last workspace by name and are created after the seeded runs, so the runs family, the
// first workspace's run list and every other run fixture stay as they were. The plan is stored in
// the run's plan_output column, which is what GET /plans/:id/changes and the assessment result
// read; nothing comes from object storage, so the payloads are the ones a real deployment serves.
// The routes reach these runs through prefixed parameters (resolvePrefixParams), so the plans
// family itself stays unseeded and GET /plans/:id keeps its not-found recording.
func seedPlanAndAssessment(t *testing.T, db *gorm.DB) {
	t.Helper()
	var workspace models.Workspace
	if err := db.Order("name DESC, id DESC").First(&workspace).Error; err != nil {
		t.Fatalf("no seeded workspace for the plan and assessment recordings: %v", err)
	}
	plan := models.PlanOutput{
		"format_version": "1.2",
		"resource_changes": []any{
			map[string]any{
				"address": "terraform_data.example", "name": "example", "type": "terraform_data", "mode": "managed",
				"provider_name": "terraform.io/builtin/terraform",
				"change":        map[string]any{"actions": []any{"create"}},
			},
		},
		"output_changes": map[string]any{"example": map[string]any{"actions": []any{"create"}}},
		"AddCount":       1, "ChangeCount": 0, "DestroyCount": 0, "OutputChangeCount": 1,
	}
	finished := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
	for _, run := range []*models.Run{
		{Message: goldenPlanRunMessage},
		{Message: goldenAssessmentRunMessage, Assessment: true},
	} {
		run.WorkspaceID, run.Operation, run.Status = workspace.ID, models.RunOperationPlanOnly, models.RunStatusPlannedAndFinished
		run.PlanOutput, run.CompletedAt = plan, &finished
		run.Attempt = 2
		if err := db.Create(run).Error; err != nil {
			t.Fatalf("seed %s: %v", run.Message, err)
		}
		input := models.RunnerPlanInput{RunID: run.ID, WorkspaceID: run.WorkspaceID, Attempt: 1, ProviderLockMode: "update", ProviderLockLevel: "organization", CommittedProviders: map[string]models.ProviderLockSelection{}}
		if run.Assessment {
			input.CommittedProviders = nil // The handout could not read the lock file.
		}
		if err := db.Create(&input).Error; err != nil {
			t.Fatalf("seeding provider lock assignment: %v", err)
		}
		report := models.RunProviderLockObservation{RunID: run.ID, Phase: "plan", Attempt: 1, Observation: []byte(`{"providers":[]}`)}
		if run.Message == goldenPlanRunMessage {
			report.Observation = []byte(`{"initialized":true,"providers":[{"source_address":"registry.opentofu.org/example/test","version":"1.0.0","hashes":["zh:abcd"],"installed":true,"configured_source":"registry"}]}`)
		}
		if err := db.Create(&report).Error; err != nil {
			t.Fatalf("seeding provider lock report: %v", err)
		}
		report.Phase, report.Attempt = "apply", 2
		if err := db.Create(&report).Error; err != nil {
			t.Fatalf("seeding apply provider lock report: %v", err)
		}
	}
}

// recordingVCSAccount names the VCS connection seedVCSConnection adds.
const recordingVCSAccount = "golden-recording"

// seedVCSConnection gives the connection reads something to answer: a connection whose health holds
// a value for every member and whose one branch was moved by a poll, with the event of that poll.
// Its rate budget stays plentiful, so its status does not depend on the wall clock.
func seedVCSConnection(t *testing.T, db *gorm.DB) {
	t.Helper()
	var org models.Organization
	if err := db.Order("name, id").First(&org).Error; err != nil {
		t.Fatalf("no seeded organization for the VCS connection: %v", err)
	}
	at := time.Date(2026, time.March, 29, 12, 0, 0, 0, time.UTC)
	failed, reset, limit, remaining := at.Add(-time.Hour), at.Add(time.Hour), 5000, 4200
	conn := models.VCSConnection{
		ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub,
		AccountName: recordingVCSAccount, AccountType: "organization", InstallationID: "1", TokenExpiresAt: &reset,
	}
	target := models.VCSPollTarget{
		ID: uuid.New(), OrganizationID: org.ID, VCSConnectionID: conn.ID, Repository: recordingVCSAccount + "/infra",
		NextPollAt: at, LastPolledAt: &at, LastErrorClass: models.VCSErrorServer, LastErrorAt: &failed,
	}
	for _, row := range []any{
		&conn, &target,
		&models.VCSRefCheckpoint{
			TargetID: target.ID, Branch: "main", Commit: strings.Repeat("1", 40), Dispatched: true,
			ObservedAt: &at, AdvancedBy: models.VCSChangeSourcePoll,
		},
		&models.VCSConnectionHealth{
			VCSConnectionID: conn.ID, OrganizationID: org.ID,
			RateLimit: &limit, RateRemaining: &remaining, RateResetAt: &reset, RateObservedAt: &at,
			LastSuccessAt: &at, LastErrorClass: models.VCSErrorServer, LastErrorStatus: 502, LastErrorAt: &failed,
			LastWebhookAt: &at, LastPollAt: &at,
		},
		&models.WebhookEvent{
			OrganizationID: &org.ID, EventType: "push", Provider: string(models.VCSProviderGitHub),
			Repository: target.Repository, Branch: "main", Commit: strings.Repeat("1", 40), Status: "success",
			Message: "Golden recording: a change a poll found", DeliveredAt: at, ProcessedAt: &at, Source: models.VCSChangeSourcePoll,
		},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	// Give the retained checkpoint a live consumer, as the poll-state route only lists tracked branches.
	var workspace models.Workspace
	if err := db.Select("workspaces.id").Joins("JOIN projects ON projects.id = workspaces.project_id").
		Where("projects.organization_id = ?", org.ID).Order("workspaces.name DESC, workspaces.id").Take(&workspace).Error; err != nil {
		t.Fatalf("finding a workspace for the recorded poll target: %v", err)
	}
	if err := db.Model(&workspace).Updates(map[string]any{
		"vcs_connection_id": conn.ID, "vcs_provider": string(conn.Provider),
		"vcs_repository": target.Repository, "vcs_branch": "main",
	}).Error; err != nil {
		t.Fatalf("linking a workspace to the recorded poll target: %v", err)
	}
}

// The messages of the runs seedPlanAndAssessment adds, which resolvePrefixParams looks them up by.
const (
	goldenPlanRunMessage       = "Golden recording: a stored plan"
	goldenAssessmentRunMessage = "Golden recording: a drift check that found drift"
)

// The schedules seedScheduleStates adds; their names sort after every seeded schedule name.
const (
	historySchedule      = "zz-state-history"
	playbookSchedule     = "zz-state-playbook"
	workflowSchedule     = "zz-state-workflow"
	refusedSchedule      = "zz-state-workflow-refused"
	withheldSchedule     = "zz-state-workflow-withheld"
	vcsInventorySchedule = "zz-state-vcs-inventory"
)

// seedScheduleStates adds schedules in the states that show the schedule resource's optional
// members, which the seeded schedules (disabled, UTC, run long before now) do not: an active
// window and a creator, a failed job in the last 24 hours (recent-runs, latest-failure and the
// last job), a playbook sync whose failed work item it requested, a workflow that skipped a run, and a VCS inventory
// sync that recorded why it requested nothing. Its runs are dated from the wall clock, because the
// handler reads the last 24 hours from it; their timestamps are normalised away.
func seedScheduleStates(t *testing.T, db *gorm.DB) {
	t.Helper()
	var first models.AnsibleSchedule
	if err := db.Order("name, id").First(&first).Error; err != nil {
		t.Fatalf("no seeded schedule to base the schedule recordings on: %v", err)
	}
	var template models.AnsibleJobTemplate
	if err := db.Where("id = ?", first.JobTemplateID).Take(&template).Error; err != nil {
		t.Fatalf("no seeded job template: %v", err)
	}
	var workflow models.AnsibleWorkflow
	if err := db.Where("organization_id = ?", first.OrganizationID).Order("name, id").First(&workflow).Error; err != nil {
		t.Fatalf("no seeded workflow: %v", err)
	}
	var user models.User
	if err := db.Order("email").First(&user).Error; err != nil {
		t.Fatalf("no seeded user: %v", err)
	}
	ran := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	finished := ran.Add(2 * time.Minute)
	start, end := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC), time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	create := func(v any, what string) {
		if err := db.Create(v).Error; err != nil {
			t.Fatalf("seed %s: %v", what, err)
		}
	}

	history := models.AnsibleSchedule{
		OrganizationID: first.OrganizationID, Name: historySchedule, Type: models.ScheduleTypeJobTemplate,
		JobTemplateID: &template.ID, CronExpression: "0 * * * *", Timezone: "UTC", Status: models.ScheduleStatusDisabled,
		StartDateTime: &start, EndDateTime: &end, CreatedBy: &user.ID,
	}
	create(&history, historySchedule)
	job := models.AnsibleJob{
		ID: uuid.New(), ProjectID: template.ProjectID, InventoryID: template.InventoryID, PlaybookID: &template.PlaybookID,
		TemplateID: &template.ID, Name: historySchedule + "-run", JobType: models.AnsibleJobTypeRun, LaunchType: models.JobLaunchScheduled,
		Status: models.AnsibleJobStatusFailed, ScheduleID: &history.ID, ScheduledFor: &ran,
		StartedAt: &ran, FinishedAt: &finished, CreatedAt: ran,
		// One warning of each kind, so the API reference has their schema. A fixture sorts
		// a list by its text, and the first entry decides a member's format: "the sync failed" puts
		// the one with the empty source-id first, so the reference does not call it a UUID.
		InventorySyncWarnings: models.InventorySyncWarnings{
			{Kind: models.InventorySyncWarningInventoryFile, SourceName: "inventory file", FailedAt: ran, Error: "the sync failed"},
			{SourceID: uuid.New(), SourceName: "cloud", FailedAt: ran, Error: "the sync was canceled", LastSuccessfulSyncAt: &ran},
		},
	}
	create(&job, "the history schedule's job")
	if err := db.Model(&history).Updates(map[string]any{
		"last_run_at": ran, "last_job_id": job.ID, "last_run_status": "failed", "run_count": 1,
	}).Error; err != nil {
		t.Fatalf("record the history schedule's run: %v", err)
	}

	playbook := models.AnsibleSchedule{
		OrganizationID: first.OrganizationID, Name: playbookSchedule, Type: models.ScheduleTypePlaybookSync,
		PlaybookID: &template.PlaybookID, CronExpression: "0 4 * * *", Timezone: "UTC", Status: models.ScheduleStatusDisabled,
	}
	create(&playbook, playbookSchedule)
	item := models.WorkItem{
		OrganizationID: first.OrganizationID, ProjectID: &template.ProjectID, Kind: models.WorkItemPlaybookSnapshot,
		PlaybookID: &template.PlaybookID, TriggeredBy: "schedule", Status: models.WorkItemStatusFailed, Attempt: 1,
		ImageLevel: "platform", TimeoutSeconds: 3600, QueuedAt: &ran, StartedAt: &ran, FinishedAt: &finished,
		// Created now, after the seeded work item, which :id resolves to by created_at.
		ScheduleID: &playbook.ID, ScheduledFor: &ran, CreatedAt: time.Now().UTC(),
	}
	create(&item, "the playbook schedule's work item")
	if err := db.Model(&playbook).Updates(map[string]any{
		"last_run_at": ran, "last_work_item_id": item.ID, "last_run_status": "failed", "run_count": 1,
	}).Error; err != nil {
		t.Fatalf("record the playbook schedule's run: %v", err)
	}

	scheduledWorkflow := models.AnsibleSchedule{
		OrganizationID: first.OrganizationID, Name: workflowSchedule, Type: models.ScheduleTypeWorkflow,
		WorkflowID: &workflow.ID, CronExpression: "0 5 * * *", Timezone: "UTC", Status: models.ScheduleStatusDisabled,
	}
	create(&scheduledWorkflow, workflowSchedule)
	workflowJob := models.AnsibleWorkflowJob{
		WorkflowID: workflow.ID, Name: workflowSchedule + "-run", Status: "failed", ScheduleID: &scheduledWorkflow.ID, ScheduledFor: &ran,
		StartedAt: &ran, FinishedAt: &finished, CreatedAt: ran,
	}
	create(&workflowJob, "the workflow schedule's run")
	create(&models.AnsibleJob{
		ID: uuid.New(), ProjectID: template.ProjectID, InventoryID: template.InventoryID, PlaybookID: &template.PlaybookID,
		TemplateID: &template.ID, Name: workflowSchedule + "-step", JobType: models.AnsibleJobTypeRun,
		LaunchType: models.JobLaunchWorkflow, WorkflowJobID: &workflowJob.ID, Status: models.AnsibleJobStatusFailed,
		StartedAt: &ran, FinishedAt: &finished, CreatedAt: ran.Add(-time.Minute),
	}, "the workflow schedule's step")
	create(&models.AnsibleWorkflowJob{
		WorkflowID: workflow.ID, Name: workflowSchedule + "-run-now", Status: "successful", ScheduleID: &scheduledWorkflow.ID,
		StartedAt: &ran, FinishedAt: &finished, CreatedAt: ran.Add(-time.Minute),
	}, "the workflow schedule's Run now")
	if err := db.Model(&scheduledWorkflow).Updates(map[string]any{
		"last_run_at": ran, "last_workflow_job_id": workflowJob.ID, "last_run_status": "failed", "run_count": 1,
	}).Error; err != nil {
		t.Fatalf("record the workflow schedule's run: %v", err)
	}
	if err := repository.RecordScheduleSkip(db, models.AnsibleScheduleSkip{
		ScheduleID: scheduledWorkflow.ID, ScheduledFor: finished, SkippedAt: finished, Reason: models.ScheduleSkipPreviousQueued,
	}); err != nil {
		t.Fatalf("seed the workflow schedule's skip: %v", err)
	}
	create(&models.AnsibleSchedule{
		OrganizationID: first.OrganizationID, Name: refusedSchedule, Type: models.ScheduleTypeWorkflow,
		WorkflowID: &workflow.ID, CronExpression: "0 5 * * *", Timezone: "UTC", Status: models.ScheduleStatusDisabled,
		LastRunAt: &ran, LastRunStatus: "failed", RunCount: 1,
	}, refusedSchedule)
	// Its workflow was deleted, so its runs are withheld from the recording's owner, as they are from
	// a caller who may not read the workflow.
	create(&models.AnsibleSchedule{
		OrganizationID: first.OrganizationID, Name: withheldSchedule, Type: models.ScheduleTypeWorkflow,
		CronExpression: "0 5 * * *", Timezone: "UTC", Status: models.ScheduleStatusDisabled,
		LastRunAt: &ran, LastRunStatus: "failed", LastWorkflowJobID: &workflowJob.ID, RunCount: 1,
	}, withheldSchedule)
	create(&models.AnsibleSchedule{
		OrganizationID: first.OrganizationID, Name: vcsInventorySchedule, Type: models.ScheduleTypeInventorySync,
		InventoryID: &template.InventoryID, CronExpression: "0 6 * * *", Timezone: "UTC", Status: models.ScheduleStatusDisabled,
		LastRunAt: &ran, LastRunStatus: "failed", RunCount: 1,
		LastRunError: "the inventory's file has not synced successfully yet",
	}, vcsInventorySchedule)
}

// --- fixture identity -------------------------------------------------------

// goldenFixture is what gets committed: the status and the normalised body. Headers are
// deliberately excluded - they are not what this migration changes, and Date/Content-Length
// would make every fixture volatile.
type goldenFixture struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Body   any    `json:"body"`
	// Variants are the normalised bodies of the route's goldenVariants, in their order.
	Variants []any `json:"variants,omitempty"`
	// NullTypes are written to the route manifest beside the other facts taken from the code.
	NullTypes []*openapi.Schema `json:"-"`
}

var (
	uuidRe      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	timestampRe = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b`)
	// TFE-style identifiers are a short lowercase prefix and 16 base62 characters: ws-, run-,
	// var-, varset-, cv-, sv-. Matching the SHAPE rather than an enumerated prefix list is
	// deliberate - the enumeration missed `var-` and those identifiers reached the fixtures
	// verbatim, so they differed on every reseed and ten fixtures failed to reproduce.
	tfeIDRe = regexp.MustCompile(`\b[a-z]{2,8}-[A-Za-z0-9]{16}\b`)
	tokenRe = regexp.MustCompile(`\btfe-[A-Za-z0-9_\-]{16,}\b`)
	// Signed log-read URLs carry an HMAC token with an embedded expiry, so the value is
	// different on every run and every key rotation: in the query of the older form, and in the
	// path of a log-read-url (/logs/{plan,apply}/<token>).
	logTokenRe     = regexp.MustCompile(`token=[A-Za-z0-9_\-.]+`)
	logPathTokenRe = regexp.MustCompile(`/logs/(plan|apply)/[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
)

// normalise replaces values that differ between runs with stable placeholders, recursing
// through the parsed value tree rather than editing raw JSON.
//
// This targets values, and keys that are ids: other keys, types, nulls and structure are all preserved, which is
// exactly what the typed-response migration must not change. A field that changed from a
// UUID string to null, or from a string to a number, still fails the comparison because the
// placeholder is a string and the shape around it is untouched.
func normalise(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			// An object keyed by id (the upcoming-runs list form answers one entry per schedule
			// id) keeps its shape with the key as a placeholder; a fixed key stays as it is.
			if uuidRe.MatchString(k) && uuidRe.FindString(k) == k {
				k = "<uuid>"
			}
			out[k] = normalise(val)
			// The version of a workflow's graph is calculated over its ids.
			if s, ok := val.(string); ok && k == "graph-revision" && len(s) == 64 {
				out[k] = "<revision>"
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalise(val)
		}
		// Collections are sorted by their serialised form, because the API does not guarantee
		// an order to preserve. The list handlers query without ORDER BY, so Postgres returns
		// rows in heap order and the same request yields a different sequence between runs -
		// GET /api/v2/teams/:id/relationships/organization-memberships led with tom.okafor on
		// one run and priya.raman on the next.
		//
		// The cost is real and worth stating: this harness cannot catch a change in list
		// ordering. It is accepted because the typed-response migration replaces how a payload
		// is BUILT, not the query that orders it, and because pinning an order the product
		// does not define would make the suite flaky rather than strict. Unstable ordering is
		// its own defect - it also makes paginated results able to repeat or skip rows - and
		// is tracked separately.
		sort.Slice(out, func(i, j int) bool {
			a, _ := json.Marshal(out[i])
			b, _ := json.Marshal(out[j])
			return string(a) < string(b)
		})
		return out
	case string:
		s := t
		s = tokenRe.ReplaceAllString(s, "<token>")
		s = logTokenRe.ReplaceAllString(s, "token=<signed>")
		s = logPathTokenRe.ReplaceAllString(s, "/logs/$1/<signed>")
		s = uuidRe.ReplaceAllString(s, "<uuid>")
		s = timestampRe.ReplaceAllString(s, "<timestamp>")
		s = tfeIDRe.ReplaceAllString(s, "<id>")
		return s
	default:
		return v
	}
}

// fixtureName turns a method and route pattern into a stable filename. The rule lives in
// errorcases so the named error cases and the generator name files the same way.
func fixtureName(method, routePath string) string {
	return errorcases.FixtureName(method, routePath)
}

// --- harness ----------------------------------------------------------------

type goldenHarness struct {
	userID   uuid.UUID
	db       *gorm.DB
	router   *gin.Engine
	redis    *queue.RedisQueue
	auth     *auth.Service // the request authentication, so a test can wrap its identity store
	token    string
	families map[string]string            // resource-family segment -> identifier from seeded data
	named    map[string]string            // parameter name -> value, for self-describing parameters
	prefixed map[string]map[string]string // path prefix -> parameter name -> value
}

// harnessIdentity is everything buildHarnessRouter needs to know about the identity provider.
//
// It is an explicit argument rather than something the builder reads from the environment for
// one reason: the recorders must not share it by accident. The read and error fixtures pin what
// the /auth and /api/v2/settings routes answer with the settings identityFromEnv returns - 14 of
// them record Zitadel's 401 for an empty token. A recorder that needs a working token (the write
// recorder, #869) passes its own, and the others keep passing exactly what they always read, so
// giving one of them credentials can never change what another one records.
type harnessIdentity struct {
	Issuer       string
	InternalAddr string
	PAT          string
	// CustomRequestHeaders and NotificationMode are left at their zero values by
	// identityFromEnv, which is what every fixture recorded before #869 saw.
	CustomRequestHeaders string
	NotificationMode     v2handlers.NotificationMode
	// BFFClientID and BFFClientSecret are the confidential browser sign-in client. The write
	// recorder sets them from the dev stack, so its sign-ins redeem at the real Zitadel; the
	// read and error recorders leave them empty and get placeholders.
	BFFClientID     string
	BFFClientSecret string
}

// identityFromEnv is the identity configuration the read and error recorders have always used:
// the Zitadel coordinates in the process environment, with the dev stack's issuer as default.
func identityFromEnv() harnessIdentity {
	issuer := os.Getenv("ZITADEL_ISSUER")
	if issuer == "" {
		issuer = "http://localhost:8080"
	}
	return harnessIdentity{
		Issuer:       issuer,
		InternalAddr: os.Getenv("ZITADEL_INTERNAL_ADDR"),
		PAT:          os.Getenv("ZITADEL_LOGIN_SERVICE_USER_TOKEN"),
	}
}

// buildHarnessRouter mounts the router the SERVER mounts, not just its v2 half.
//
// This used to call v2routes.SetupV2Routes directly, which registered 406 of the 465 routes the
// binary serves. Production calls routes.SetupRoutes, which registers 59 of its own - all of
// /api/v2/settings (2FA, API keys, profile, sessions, password) and the entire /auth proxy - and
// then delegates to SetupV2Routes for the rest.
//
// The consequence was not confined to this file. The manifest this harness writes is what
// openapi-gen builds the published document from, so those 59 endpoints were absent from the
// artifact we publish as the API's description: a consumer generating a client from it could not
// enrol a second factor, list their API keys or change their password. They had no fixtures
// either, so no response shape or error envelope of theirs had ever been pinned, and they were
// invisible to every fixture-derived gate - the pagination census, the query-parameter
// derivation, the response-typing guard's fixture half (#790).
//
// What the /api/v2/settings fixtures pin is the refusal, not the handlers, and the same goes for
// /api/v2/tokens and POST /api/v2/oauth/authorize. The harness authenticates with an API token,
// and those surfaces admit only an interactive sign-in (middleware.InteractiveOnly), so all
// seventeen of their routes record the guard's 403. That is a true response for a token caller
// and it keeps the routes in the manifest and the published document. The bodies the settings
// pages receive are recorded by the write recorder, which signs in with a browser session: its
// writes, and its session-only reads (#902), whose success the generator adds beside the 403.
//
// SetupRoutes nil-guards each service and simply omits its routes when one is absent, so the
// services have to be real instances rather than nils. They are constructed against the Zitadel
// coordinates in the environment; the gRPC clients they build are lazy, so construction succeeds
// without a reachable instance and the routes register either way. A service that cannot be
// constructed is logged and passed as nil, which loses its routes rather than the whole run - the
// alternative is a harness that refuses to record anything at all when Zitadel is down.
func buildHarnessRouter(t *testing.T, db *gorm.DB, authService *auth.Service, id harnessIdentity, opts ...v2routes.Option) *gin.Engine {
	t.Helper()
	return buildHarnessRouterWithExchange(t, db, authService, id, nil, fixtureExchangeClient(t), opts...)
}

// buildHarnessRouterWithGitHub is buildHarnessRouter with a GitHub App, which the harness
// otherwise runs without. Tests that need one point it at a fake GitHub.
func buildHarnessRouterWithGitHub(t *testing.T, db *gorm.DB, authService *auth.Service, id harnessIdentity, githubApp *vcs.GitHubAppManager, opts ...v2routes.Option) *gin.Engine {
	t.Helper()
	return buildHarnessRouterWithExchange(t, db, authService, id, githubApp, fixtureExchangeClient(t), opts...)
}

// fixtureExchangeClient is the terraform login exchange client of a router whose recorder owns no
// Redis: an in-memory Redis this test starts and stops. SetupRoutes registers POST
// /api/v2/oauth/token only with a client, and shares the same client with the v2 log buffer.
func fixtureExchangeClient(t *testing.T) *queue.RedisQueue {
	t.Helper()
	mr := miniredis.RunT(t)
	port, err := strconv.Atoi(mr.Port())
	if err != nil {
		t.Fatalf("parse the fixture Redis port: %v", err)
	}
	q, err := queue.NewRedisQueue(mr.Host(), port, "", 0)
	if err != nil {
		t.Fatalf("connect to the fixture Redis: %v", err)
	}
	t.Cleanup(func() { _ = q.Close() })
	return q
}

// harnessRedisConfig is the Redis configuration the harness's routers prepare for their other Redis
// consumers, read from the environment as the API reads it at startup.
func harnessRedisConfig(t *testing.T) queue.Prepared {
	t.Helper()
	p, err := queue.Prepare(queue.ConfigFromEnv())
	if err != nil {
		t.Fatalf("prepare the Redis configuration: %v", err)
	}
	return p
}

// buildHarnessRouterWithExchange is buildHarnessRouterWithGitHub with the terraform login exchange
// client the caller owns: the write recorder passes one on the slot's Redis, which its successful
// exchange seeds.
func buildHarnessRouterWithExchange(t *testing.T, db *gorm.DB, authService *auth.Service, id harnessIdentity, githubApp *vcs.GitHubAppManager, exchange *queue.RedisQueue, options ...v2routes.Option) *gin.Engine {
	t.Helper()

	// The recording pass drives every route back to back from one address, which is exactly the
	// shape the per-IP limiters exist to stop: AUTH_RATE_LIMIT defaults to 10rps/burst 20 and the
	// /auth surface alone is 40 routes. The first pass recorded a 429 for whichever route
	// happened to be ~21st, which is a fixture whose value depends on how many requests preceded
	// it - it would have compared unequal on any run that ordered them differently. Raising the
	// ceilings here keeps the recorded status a property of the endpoint rather than of its
	// position in the run.
	// The names are <PREFIX>_RPS / <PREFIX>_BURST - rateLimitFromEnv("AUTH_RATE_LIMIT", ...) in
	// routes.go reads AUTH_RATE_LIMIT_RPS, not AUTH_RATE_LIMIT.
	t.Setenv("RATE_LIMIT_RPS", "100000")
	t.Setenv("RATE_LIMIT_BURST", "100000")
	t.Setenv("AUTH_RATE_LIMIT_RPS", "100000")
	t.Setenv("AUTH_RATE_LIMIT_BURST", "100000")

	issuer, internalAddr, pat := id.Issuer, id.InternalAddr, id.PAT

	totpService, err := totp.NewService(issuer, internalAddr, pat)
	if err != nil {
		t.Logf("harness: TOTP service unavailable (%v); its routes will not be recorded", err)
		totpService = nil
	}
	profileService, err := profile.NewService(issuer, internalAddr, pat)
	if err != nil {
		t.Logf("harness: profile service unavailable (%v); its routes will not be recorded", err)
		profileService = nil
	}
	sessionsService, err := sessions.NewService(issuer, internalAddr, pat)
	if err != nil {
		t.Logf("harness: sessions service unavailable (%v); its routes will not be recorded", err)
		sessionsService = nil
	}

	apiKeyService := apikey.NewService(
		repository.NewAPIKeyRepository(db),
		repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db),
		repository.NewTeamRepository(db),
	)

	browserSessions := repository.NewBrowserSessionRepository(db)
	bffID, bffSecret := id.BFFClientID, id.BFFClientSecret
	if bffID == "" {
		bffID, bffSecret = "bff-client", "bff-secret"
	}
	sessions := auth.NewSessions(browserSessions, auth.DefaultSessionLimits, time.Now)
	proxyConfig := v2handlers.AuthProxyConfig{
		ZitadelIssuer:        issuer,
		ZitadelInternalURL:   issuer,
		PAT:                  pat,
		CustomRequestHeaders: id.CustomRequestHeaders,
		NotificationMode:     id.NotificationMode,
		// Browser sign-in is configured so GET/POST /auth/session record their real shapes
		// instead of a 503. With the write recorder's real client a sign-in completes; the read
		// and error recorders have no Zitadel and record the refusals.
		BFFClientID:        bffID,
		BFFClientSecret:    bffSecret,
		DefaultRedirectURI: "http://localhost:5173/auth/callback",
		LoginTransactions:  browserSessions,
		MethodChanges:      auth.NewMethodChangeLock(db),
		BrowserSessions:    sessions,
	}
	// The route-coverage test builds the router with no auth service, only to list its routes.
	if authService != nil {
		authService.SetBrowserSessions(sessions)
		proxyConfig.SignIn = authService
	}
	authProxy := v2handlers.NewAuthProxy(proxyConfig)
	// Sign-out and expiry end Zitadel sessions through the proxy, as in main.go.
	sessions.SetZitadel(authProxy)

	// SetupRoutes builds its own engine with gin.Default(), which installs Recovery - the same
	// thing the previous hand-rolled router had to add explicitly. Without it a panicking handler
	// aborts the binary and discards every fixture recorded so far, instead of producing the 500
	// a real client sees.
	// /readyz has a recording, so the harness gives it a pool that answers.
	probe, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	router, _ := routes.SetupRoutes(
		db, probe, exchange, harnessRedisConfig(t), authService, totpService, profileService, sessionsService, apiKeyService, githubApp, authProxy, nil, options...,
	)
	return router
}

func setupGoldenHarness(t *testing.T, opts ...v2routes.Option) *goldenHarness {
	t.Helper()
	return setupGoldenHarnessWithGitHub(t, nil, opts...)
}

// setupGoldenHarnessWithGitHub is setupGoldenHarness with a GitHub App (see
// buildHarnessRouterWithGitHub).
func setupGoldenHarnessWithGitHub(t *testing.T, githubApp *vcs.GitHubAppManager, opts ...v2routes.Option) *goldenHarness {
	t.Helper()
	if os.Getenv("DEV_INSECURE_KEY") == "" {
		// SetupV2Routes initialises the OIDC signing key and refuses an absent one.
		t.Setenv("DEV_INSECURE_KEY", "1")
	}

	db, name := goldenDB(t)
	seedGolden(t, name)

	// The tofu-version catalogue is written by SeedOfficialVersions at API startup, which a
	// throwaway database never sees - and calling it here would fetch the live version index
	// over the network, which a test must not. Inserting the static fallback list reproduces
	// exactly what a freshly booted, offline deployment holds, deterministically.
	for _, ver := range models.OfficialTofuVersions {
		if err := db.Create(&models.TofuVersion{
			Version:  ver,
			Official: true,
			Enabled:  true,
		}).Error; err != nil {
			t.Fatalf("seed tofu version %s: %v", ver, err)
		}
	}

	seedUpcomingRecording(t, db)
	seedScheduleStates(t, db)
	seedImageCollections(t, db)
	seedCaptureManifests(t, db)
	seedInventoryCredential(t, db)
	seedCredentialType(t, db)
	seedPlanAndAssessment(t, db)
	seedGoldenJobEvent(t, db)
	seedVCSConnection(t, db)
	seedGoldenUsage(t, db)

	// Real auth, not an impersonation shim: `tfe-` tokens are verified against the database
	// by apikey.Service with no Zitadel involvement, so the harness can exercise the same
	// middleware chain production uses.
	userRepo := repository.NewUserRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	apiKeyRepo := repository.NewAPIKeyRepository(db)

	authService := auth.NewService(userRepo)
	apiKeyService := apikey.NewService(apiKeyRepo, orgRepo, projectRepo, teamRepo)
	authService.SetAPIKeyService(apiKeyService)
	// Token checks read the identity sweep's verdicts, as the server wires them (#1128, D4).
	authService.SetIdentityStore(repository.NewUserIdentityRepository(db), 12*time.Hour)

	// Authenticate as a member of the seeded "owners" team. The first user in the table is
	// usually not one, and the first recording pass produced 20 forbidden responses on the
	// Ansible resources as a result - fixtures that pin the 403 envelope but say nothing about
	// the resource shapes this migration changes.
	var seedUser models.User
	err := db.Raw(`
		SELECT u.* FROM users u
		JOIN team_members tm ON tm.user_id = u.id
		JOIN teams t ON t.id = tm.team_id
		WHERE t.name = 'owners'
		ORDER BY u.email LIMIT 1`).Scan(&seedUser).Error
	if err != nil || seedUser.ID == uuid.Nil {
		if err := db.Order("email").First(&seedUser).Error; err != nil {
			t.Fatalf("no seeded user to authenticate as: %v", err)
		}
		t.Logf("no owners-team member found; falling back to the first user, expect forbidden responses")
	}
	// The token carries platform:admin so the install-wide admin routes are recorded with a
	// payload (#132); the scope is invisible inside organizations, so every other fixture is what
	// a plain user token records. grantHarnessAccess makes the user a platform administrator.
	_, token, tokErr := apiKeyService.CreateUserTokenWithScopes(seedUser.ID, "golden-harness", nil, []string{apikey.PlatformAdminScope})
	if tokErr != nil {
		t.Fatalf("mint user token: %v", tokErr)
	}

	grantHarnessAccess(t, db, seedUser.ID)

	gin.SetMode(gin.TestMode)
	redis := fixtureExchangeClient(t)
	router := buildHarnessRouterWithExchange(t, db, authService, identityFromEnv(), githubApp, redis, opts...)

	return &goldenHarness{
		userID:   seedUser.ID,
		db:       db,
		router:   router,
		redis:    redis,
		auth:     authService,
		token:    token,
		families: resolveFamilies(db),
		named:    resolveNamedParams(db),
		prefixed: resolvePrefixParams(t, db),
	}
}

func seedGoldenJobEvent(t *testing.T, db *gorm.DB) {
	t.Helper()
	jobID, ok := firstID(db, "ansible_jobs")
	if !ok {
		t.Fatal("no seeded job for the event recording")
	}
	event := models.AnsibleJobEvent{
		JobID: uuid.MustParse(jobID), Counter: 1, Event: "runner_on_ok",
		Host: "example", Task: "Print status", Play: "Check hosts", Role: "status",
		EventData: models.JobExtraVars{"stdout": "ok"},
		Stdout:    "ok", Stderr: "", Timestamp: time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC),
	}
	if err := db.Create(&event).Error; err != nil {
		t.Fatalf("seeding a job event: %v", err)
	}
}

const goldenUsageMonth = "2026-08"

func seedGoldenUsage(t *testing.T, db *gorm.DB) {
	t.Helper()
	if err := db.Exec(`
		INSERT INTO usage_executions
		    (organization_id, organization_name, kind, work_id, attempt, capacity, started_at, ended_at, closed_by)
		SELECT id, name, 'plan', 'run-golden-usage', 1, 'hosted',
		    '2026-08-03T00:00:00Z'::timestamptz, '2026-08-03T00:01:05.5Z'::timestamptz, 'claim'
		FROM organizations WHERE name = 'demo'
	`).Error; err != nil {
		t.Fatalf("seeding a usage record: %v", err)
	}
}

// --- path parameter resolution ----------------------------------------------
//
// `:id` appears on 110 routes and `:name` on 62, and both mean something different on each
// one: `:id` is a workspace under /workspaces/:id, a run under /runs/:id, a team under
// /teams/:id. Resolving by parameter NAME therefore cannot work - the first recording pass
// did exactly that and produced 137 not-found responses out of 196 fixtures, which pins the
// error envelope but says nothing about the resource shapes this migration actually changes.
//
// So resolution keys on the path segment PRECEDING the parameter, which is the resource
// family, and falls back to an explicit table for parameters whose name already says what
// they are (`:workspace_name`, `:namespace`, `:version`).

// familyTables maps a route's resource-family segment to the table its identifier lives in.
// Identifiers are read as text so a single helper covers both the uuid primary keys and the
// TFE-style prefixed string ones (ws-..., run-..., varset-...).
var familyTables = map[string]string{ //nolint:gosec // route families and table names, not credentials
	"workspaces":      "workspaces",
	"projects":        "projects",
	"runs":            "runs",
	"teams":           "teams",
	"varsets":         "variable_sets",
	"agent-pools":     "agent_pools",
	"runners":         "runners",
	"users":           "users",
	"change-requests": "change_requests",
	"variables":       "variables",
	"inventories":     "ansible_inventories",
	// These were recorded at their not-found path while the rows existed all along - the
	// resolver simply had no entry, which #758 had attributed to the seeder.
	"authentication-tokens": "api_keys",
	"registry-providers":    "providers",
	"registry-modules":      "modules",
	// Families seeded by demoseed's coverage extras (#758 Phase 3).
	"run-triggers":                "run_triggers",
	"tasks":                       "run_tasks",
	"task-stages":                 "task_stages",
	"task-results":                "task_results",
	"task-result-outcomes":        "task_results",
	"notification-configurations": "notification_configurations",
	"credentials":                 "ansible_credentials",
	"credential-types":            "ansible_credential_types",
	"inventory-sources":           "ansible_inventory_sources",
	"inventory-syncs":             "ansible_inventory_syncs",
	"workflows":                   "ansible_workflows",
	"workflow-jobs":               "ansible_workflow_jobs",
	"team-projects":               "team_project_accesses",
	"team-workspaces":             "team_workspace_accesses",
	// The admin tofu-version catalogue is auto-migrated with 65 rows; only the resolver entry
	// was missing. Groups and hosts are seeded by the coverage extras.
	"terraform-versions": "tofu_versions",
	"groups":             "ansible_inventory_groups",
	"hosts":              "ansible_inventory_hosts",
	"job-templates":      "ansible_job_templates",
	"jobs":               "ansible_jobs",
	"playbooks":          "ansible_playbooks",
	"schedules":          "ansible_schedules",
	"work-items":         "work_items",
	"identity-bindings":  "identity_bindings",
	"pull-secrets":       "pull_secrets",
	"run-images":         "run_images",
	// One seeded ssh-key credential serves both: the native routes read every kind, TFE's
	// ssh-keys routes the ssh-key kind.
	"git-credentials": "git_credentials",
	"ssh-keys":        "git_credentials",
}

// orderColumn picks a deterministic sort key for a table.
//
// Ordering by `id` looks obvious and is wrong: primary keys here are uuid_generate_v4() or
// randomly generated TFE-style strings, so they are freshly random on every seed and
// "ORDER BY id LIMIT 1" selects a DIFFERENT row each run. That produced fixtures that failed
// to reproduce on the very next run - the harness authenticated as lena.fischer once and
// priya.raman the next time. A golden harness that cannot reproduce its own recording is worse
// than none, because every real regression arrives buried in noise.
//
// So order by a stable business key: `name` where the table has one, otherwise `created_at`
// (whose absolute value moves between runs but whose ordering does not), and only then `id`.
func orderColumn(db *gorm.DB, table string) string {
	var cols []string
	if err := db.Raw(`
		SELECT column_name FROM information_schema.columns WHERE table_name = ?`, table).Scan(&cols).Error; err != nil {
		return "id"
	}
	has := map[string]bool{}
	for _, c := range cols {
		has[c] = true
	}
	switch {
	case has["name"]:
		return "name"
	case has["created_at"]:
		return "created_at"
	default:
		return "id"
	}
}

// firstID returns one table's identifier as text, chosen deterministically.
func firstID(db *gorm.DB, table string) (string, bool) {
	return firstCol(db, table, "id")
}

func firstCol(db *gorm.DB, table, col string) (string, bool) {
	var v string
	q := fmt.Sprintf("SELECT %q::text FROM %q ORDER BY %q, id LIMIT 1", col, table, orderColumn(db, table))
	if err := db.Raw(q).Scan(&v).Error; err != nil || v == "" {
		return "", false
	}
	return v, true
}

// grantHarnessAccess gives the authenticating principal every permission in the model.
//
// The harness records RESPONSE SHAPES, and a 403 pins the error envelope rather than the
// resource. The first pass with a seeded owners-team member still returned 403 on all 20
// Ansible resource routes, because those go through CheckAnsibleResourcePermission with the
// inventory's project scope and the seeded team carries no project access. Authorization
// itself is not this harness's job - authz_matrix_test.go owns that, and deliberately runs
// under-privileged principals - so here the principal is maximally privileged and the
// fixtures capture payloads instead of denials.
//
// The organization flags are read from the schema rather than listed, so a new permission
// column cannot silently reintroduce a 403 and quietly shrink coverage.
func grantHarnessAccess(t *testing.T, db *gorm.DB, userID uuid.UUID) {
	t.Helper()

	// The harness user is a platform administrator, so the admin routes record their payloads.
	if err := db.Exec(`UPDATE users SET platform_admin = true WHERE id = ?`, userID).Error; err != nil {
		t.Fatalf("make the harness user a platform administrator: %v", err)
	}

	var teamIDs []string
	if err := db.Raw(`SELECT team_id::text FROM team_members WHERE user_id = ?`, userID).Scan(&teamIDs).Error; err != nil {
		t.Fatalf("look up harness teams: %v", err)
	}
	if len(teamIDs) == 0 {
		t.Fatalf("harness user %s belongs to no team; fixtures would record authorization failures", userID)
	}

	var boolCols []string
	if err := db.Raw(`
		SELECT column_name FROM information_schema.columns
		WHERE table_name = 'team_organization_accesses' AND data_type = 'boolean'
		ORDER BY column_name`).Scan(&boolCols).Error; err != nil {
		t.Fatalf("read permission columns: %v", err)
	}
	if len(boolCols) == 0 {
		t.Fatal("team_organization_accesses has no boolean permission columns - schema assumption broken")
	}
	sets := make([]string, 0, len(boolCols))
	for _, c := range boolCols {
		sets = append(sets, fmt.Sprintf("%q = true", c))
	}
	if err := db.Exec(fmt.Sprintf(
		"UPDATE team_organization_accesses SET %s WHERE team_id IN (?)", strings.Join(sets, ", ")),
		teamIDs).Error; err != nil {
		t.Fatalf("grant organization access: %v", err)
	}

	// Project-scoped checks read TeamProjectAccess; "admin" is the highest fixed level.
	for _, teamID := range teamIDs {
		if err := db.Exec(`
			INSERT INTO team_project_accesses (id, team_id, project_id, access)
			SELECT uuid_generate_v4(), ?, p.id, 'admin' FROM projects p
			ON CONFLICT (team_id, project_id) DO UPDATE SET access = 'admin'`, teamID).Error; err != nil {
			t.Fatalf("grant project access: %v", err)
		}
	}
}

// resolveFamilies builds the family-segment lookup from the seeded data. A family with no
// seeded rows is simply absent, and its routes record the not-found path - which is still a
// real fixture pinning the shared error envelope, and is reported by TestGoldenResolution so
// the gap is visible rather than assumed.
func resolveFamilies(db *gorm.DB) map[string]string {
	out := map[string]string{}
	for family, table := range familyTables {
		if id, ok := firstID(db, table); ok {
			out[family] = id
		}
	}
	if name, ok := firstCol(db, "organizations", "name"); ok {
		out["organizations"] = name
	}
	return out
}

// prefixParams resolves parameters by WHERE they appear, and resolves them as a SET.
//
// Two problems live here, and the second is the subtle one.
//
// First, the registry protocol reuses parameter names across resources:
// /v1/modules/:namespace/:name/:provider and /v1/providers/:namespace/:name/:version. A lookup
// keyed on the parameter name alone cannot tell them apart, so every /v1/providers route
// resolved :namespace from the MODULES table and :name fell through to the organization name.
//
// Second, and this is what a per-parameter resolver cannot fix at all: these routes need values
// that BELONG TOGETHER. Picking the first namespace, the first name and the first version
// independently yields a coordinate triple that may name nothing, and the endpoint answers 404
// while every individual row exists. The same defeats
// /varsets/:id/relationships/vars/:variable_id, where the first variable set and the first
// variable-set variable are usually unrelated.
//
// So each entry resolves one CONSISTENT row with a single joined query.
func resolvePrefixParams(t *testing.T, db *gorm.DB) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{}

	// One real provider coordinate: namespace, name and a version that exists for it.
	var prov struct {
		Namespace string
		Name      string
		Version   string
	}
	if err := db.Raw(`
		SELECT p.namespace, p.name, pv.version
		FROM providers p JOIN provider_versions pv ON pv.provider_id = p.id
		ORDER BY p.namespace, p.name, pv.version LIMIT 1`).Scan(&prov).Error; err == nil && prov.Name != "" {
		out["/v1/providers"] = map[string]string{
			"namespace": prov.Namespace,
			"name":      prov.Name,
			"version":   prov.Version,
		}
		out["/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions"] = map[string]string{
			"name":          prov.Namespace,
			"namespace":     prov.Namespace,
			"provider_name": prov.Name,
		}
	}

	// One real module coordinate.
	var mod struct {
		Namespace string
		Name      string
		Provider  string
		Version   string
	}
	if err := db.Raw(`
		SELECT m.namespace, m.name, m.provider, mv.version
		FROM modules m JOIN module_versions mv ON mv.module_id = m.id
		ORDER BY m.namespace, m.name, mv.version LIMIT 1`).Scan(&mod).Error; err == nil && mod.Name != "" {
		out["/v1/modules"] = map[string]string{
			"namespace": mod.Namespace,
			"name":      mod.Name,
			"provider":  mod.Provider,
			"version":   mod.Version,
		}
	}

	// A variable set together with a variable that actually belongs to it.
	var vs struct {
		SetID string
		VarID string
	}
	if err := db.Raw(`
		SELECT vs.id AS set_id, vsv.id AS var_id
		FROM variable_sets vs JOIN variable_set_variables vsv ON vsv.variable_set_id = vs.id
		-- ORDER BY the variable's KEY, not its id: TFE-style ids are randomly generated, so
		-- ordering by one picks a different row on each seeding run and the fixture churns.
		ORDER BY vs.name, vsv.key LIMIT 1`).Scan(&vs).Error; err == nil && vs.VarID != "" {
		pair := map[string]string{"id": vs.SetID, "variable_id": vs.VarID}
		out["/api/v2/varsets"] = pair
		out["/api/v2/organizations/:name/varsets"] = pair
	}

	// A workspace variable that belongs to the workspace the family lookup resolves. The
	// name-based fallback would hand this route a variable-set variable id, and an arbitrary
	// variable would not belong to the resolved workspace either way.
	var wv struct {
		WsID  string
		VarID string
	}
	if err := db.Raw(`
		SELECT w.id AS ws_id, v.id AS var_id
		FROM workspaces w JOIN variables v ON v.workspace_id = w.id
		ORDER BY w.name, v.key LIMIT 1`).Scan(&wv).Error; err == nil && wv.VarID != "" {
		out["/api/v2/workspaces/:id/vars"] = map[string]string{"id": wv.WsID, "variable_id": wv.VarID}
	}

	// The value-free plan change list and the assessment result of the runs seedPlanAndAssessment
	// adds (#1387). Keyed by the full route, so GET /plans/:id stays at its not-found path.
	for route, message := range map[string]string{
		"/api/v2/plans/:id/changes":      goldenPlanRunMessage,
		"/api/v2/runs/:id/provider-lock": goldenPlanRunMessage,
		"/api/v2/assessment-results/:id": goldenAssessmentRunMessage,
	} {
		if id, ok := runIDByMessage(db, message); ok {
			out[route] = map[string]string{"id": id}
		}
	}

	return out
}

func runIDByMessage(db *gorm.DB, message string) (string, bool) {
	var id string
	if err := db.Raw(`SELECT id FROM runs WHERE message = ? ORDER BY id LIMIT 1`, message).Scan(&id).Error; err != nil || id == "" {
		return "", false
	}
	return id, true
}

// namedParams covers parameters whose own name determines the value, independent of family.
func resolveNamedParams(db *gorm.DB) map[string]string {
	p := map[string]string{}
	if id, ok := firstID(db, "organizations"); ok {
		p["organization_id"] = id
	}
	var assessed struct {
		ID   string
		Name string
	}
	if err := db.Raw(`SELECT w.id, w.name FROM workspaces w JOIN runs r ON r.workspace_id = w.id WHERE r.message = ?`, goldenAssessmentRunMessage).Scan(&assessed).Error; err == nil && assessed.ID != "" {
		p["recording_assessed_workspace_id"] = assessed.ID
		p["recording_assessed_workspace_name"] = assessed.Name
	}
	if name, ok := firstCol(db, "organizations", "name"); ok {
		p["name"] = name // only reached when the family lookup misses
		p["org_name"] = name
		p["organization_name"] = name
	}
	if v, ok := firstCol(db, "workspaces", "name"); ok {
		p["workspace_name"] = v
	}
	if v, ok := firstCol(db, "projects", "name"); ok {
		p["project_name"] = v
	}
	if v, ok := firstCol(db, "teams", "name"); ok {
		p["teamName"] = v
		p["team_name"] = v
	}
	if v, ok := firstID(db, "runs"); ok {
		p["run_id"] = v
	}
	if v, ok := firstID(db, "workspaces"); ok {
		p["workspace_id"] = v
	}
	if v, ok := firstID(db, "ansible_schedules"); ok {
		p["schedule_id"] = v
	}
	for param, name := range map[string]string{
		"recording_moved_schedule_id":             upcomingMovedSchedule,
		"recording_removed_schedule_id":           upcomingRemovedSchedule,
		"recording_history_schedule_id":           historySchedule,
		"recording_playbook_schedule_id":          playbookSchedule,
		"recording_workflow_schedule_id":          workflowSchedule,
		"recording_refused_workflow_schedule_id":  refusedSchedule,
		"recording_withheld_workflow_schedule_id": withheldSchedule,
		"recording_vcs_inventory_schedule_id":     vcsInventorySchedule,
		"recording_inventory_source_schedule_id":  "nightly-source-refresh",
	} {
		var id string
		if err := db.Raw(`SELECT id::text FROM ansible_schedules WHERE name = ?`, name).Scan(&id).Error; err == nil && id != "" {
			p[param] = id
		}
	}
	var connID string
	if err := db.Raw(`SELECT id::text FROM vcs_connections WHERE account_name = ?`, recordingVCSAccount).Scan(&connID).Error; err == nil && connID != "" {
		p["recording_vcs_connection_id"] = connID
	}
	var withCredential string
	if err := db.Raw(`SELECT id::text FROM ansible_inventories WHERE name = ?`, credentialInventory).Scan(&withCredential).Error; err == nil && withCredential != "" {
		p["recording_credential_inventory_id"] = withCredential
	}
	if id, ok := runIDByMessage(db, goldenAssessmentRunMessage); ok {
		p["recording_unknown_provider_coverage_run_id"] = id
	}
	for param, name := range map[string]string{"recording_history_job_id": historySchedule + "-run", "recording_step_job_id": workflowSchedule + "-step"} {
		var id string
		if err := db.Raw(`SELECT id::text FROM ansible_jobs WHERE name = ?`, name).Scan(&id).Error; err == nil && id != "" {
			p[param] = id
		}
	}
	for param, name := range map[string]string{
		"recording_scheduled_workflow_job_id": workflowSchedule + "-run",
		"recording_run_now_workflow_job_id":   workflowSchedule + "-run-now",
	} {
		var id string
		if err := db.Raw(`SELECT id::text FROM ansible_workflow_jobs WHERE name = ?`, name).Scan(&id).Error; err == nil && id != "" {
			p[param] = id
		}
	}
	// :variable_id under a varset means a variable-set variable, not a workspace variable.
	// Resolving it from the workspace `variables` table made every varset relationship route
	// answer 404 even though the variable sets themselves resolved fine.
	if v, ok := firstID(db, "variable_set_variables"); ok {
		p["variable_id"] = v
	} else if v, ok := firstID(db, "variables"); ok {
		p["variable_id"] = v
	}
	if v, ok := firstID(db, "teams"); ok {
		p["tid"] = v
	}
	// Registry coordinates: the seeded module/provider namespace and names.
	if v, ok := firstCol(db, "modules", "namespace"); ok {
		p["namespace"] = v
	}
	if v, ok := firstCol(db, "modules", "name"); ok {
		p["module_name"] = v
	}
	if v, ok := firstCol(db, "modules", "provider"); ok {
		p["provider"] = v
	}
	if v, ok := firstCol(db, "providers", "name"); ok {
		p["provider_name"] = v
	}
	p["registry"] = "private"
	p["registry_name"] = "private"
	p["version"] = "1.0.0"
	p["os"] = "linux"
	p["arch"] = "amd64"
	p["owner"] = "stackweaver"
	p["repo"] = "demo"
	return p
}

// buildPath substitutes concrete values into a gin route pattern, preferring the resource
// family (the preceding segment) over the bare parameter name.
func (h *goldenHarness) buildPath(routePath string) string {
	segs := strings.Split(routePath, "/")
	for i, seg := range segs {
		if !strings.HasPrefix(seg, ":") && !strings.HasPrefix(seg, "*") {
			continue
		}
		key := strings.TrimLeft(seg, ":*")

		// Where the parameter sits wins over what it is called: /v1/providers/:namespace is a
		// provider namespace even though /v1/modules/:namespace is a module namespace.
		matched := false
		for prefix, params := range h.prefixed {
			if !strings.HasPrefix(routePath, prefix) {
				continue
			}
			if v, ok := params[key]; ok {
				segs[i] = v
				matched = true
				break
			}
		}
		if matched {
			continue
		}

		// An explicitly named parameter says what it is regardless of position.
		if v, ok := h.named[key]; ok && (key != "name" || i == 0) {
			segs[i] = v
			continue
		}
		// Otherwise the preceding segment names the resource family.
		if i > 0 {
			if v, ok := h.families[segs[i-1]]; ok {
				segs[i] = v
				continue
			}
		}
		if v, ok := h.named[key]; ok {
			segs[i] = v
			continue
		}
		// Deterministic placeholder: a fixed UUID keeps the recorded 404 stable across runs.
		segs[i] = missingID
	}
	return strings.Join(segs, "/")
}

// missingID is a syntactically valid identifier that no seeded row can carry, so a mutating
// request using it is rejected before it changes anything.
const missingID = "00000000-0000-4000-8000-000000000000"

// errorPath fills every parameter with missingID rather than a resolved value.
func errorPath(routePath string) string {
	segs := strings.Split(routePath, "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "*") {
			segs[i] = missingID
		}
	}
	return strings.Join(segs, "/")
}

// asTheSPA adds what the SPA sends with every call to the /auth routes: its origin and the CSRF
// header the session endpoints require. Those routes are called by the browser, so this is the
// request their fixtures describe; the API-key routes ignore both.
func asTheSPA(req *http.Request) {
	if strings.HasPrefix(req.URL.Path, "/auth/") {
		req.Header.Set("Origin", "http://localhost:5173")
		req.Header.Set(middleware.CSRFHeader, "1")
	}
}

// captureGoldenHTTP keeps the shape fixtures on a real response writer, including deadline
// support before authentication. Preserve the fixture host and synthetic caller address;
// the selected-read socket tests separately prove the actual timeout behavior.
func captureGoldenHTTP(t *testing.T, router http.Handler, req *http.Request) (int, []byte) {
	t.Helper()
	remote := req.RemoteAddr
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, incoming *http.Request) {
		incoming.RemoteAddr = remote
		router.ServeHTTP(w, incoming)
	}))
	server.Config.ReadTimeout = 30 * time.Second
	server.Config.WriteTimeout = 30 * time.Second
	server.Start()
	defer server.Close()

	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	req = req.Clone(t.Context())
	req.URL.Scheme, req.URL.Host = target.Scheme, target.Host
	req.RequestURI = ""
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("the golden HTTP server has no HTTP transport")
	}
	transport.DisableCompression = true
	response, err := client.Do(req) //nolint:gosec // G704: the target is this test's owned loopback server.
	if err != nil {
		t.Fatalf("capture %s %s: %v", req.Method, req.URL.Path, err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close captured %s %s: %v", req.Method, req.URL.Path, err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", req.Method, req.URL.Path, err)
	}
	return response.StatusCode, body
}

func (h *goldenHarness) captureError(t *testing.T, method, routePath string) goldenFixture {
	t.Helper()
	target, reqBody := errorPath(routePath), "{}"
	if o, ok := goldenErrorOverrides[method+" "+routePath]; ok {
		if o.resolveParams {
			target = h.buildPath(routePath)
		}
		reqBody = o.body
	}
	req := httptest.NewRequest(method, target, strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	asTheSPA(req)
	status, raw := captureGoldenHTTP(t, h.router, req)

	var body any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			body = string(raw)
		}
	}
	return goldenFixture{Method: method, Path: routePath, Status: status, Body: normalise(body)}
}

func (h *goldenHarness) capture(t *testing.T, router http.Handler, method, routePath string) goldenFixture {
	t.Helper()
	key := method + " " + routePath
	got := h.captureWith(t, router, method, routePath, goldenParamOverrides[key])
	for _, variant := range goldenVariants[key] {
		alternate := h.captureWith(t, router, method, routePath, variant)
		got.Variants = append(got.Variants, alternate.Body)
		got.NullTypes = append(got.NullTypes, alternate.NullTypes...)
	}
	if key == goldenWorkspaceList {
		// Record the optional native metadata without changing the stock list fixture.
		alternate := h.captureWithQuery(t, router, method, routePath, nil, goldenWorkspaceCountQuery)
		got.Variants = append(got.Variants, alternate.Body)
		got.NullTypes = append(got.NullTypes, alternate.NullTypes...)
	}
	var assessmentParams map[string]string
	query := "include=current_assessment_result"
	switch key {
	case goldenWorkspaceList:
		query += "&search[name]=:recording_assessed_workspace_name"
	case "GET /api/v2/workspaces/:id":
		assessmentParams = map[string]string{"id": "recording_assessed_workspace_id"}
	case "GET /api/v2/organizations/:name/workspaces/:workspace_name":
		assessmentParams = map[string]string{"workspace_name": "recording_assessed_workspace_name"}
	default:
		return got
	}
	alternate := h.captureWithQuery(t, router, method, routePath, assessmentParams, query)
	if alternate.Status != http.StatusOK {
		t.Fatalf("recording %s with assessment results: HTTP %d", routePath, alternate.Status)
	}
	got.Variants = append(got.Variants, alternate.Body)
	got.NullTypes = append(got.NullTypes, alternate.NullTypes...)
	return got
}

// captureWith records one request to the route, resolving each parameter named in overrides to
// the named parameter it maps to, in the path and in the golden query.
func (h *goldenHarness) captureWith(t *testing.T, router http.Handler, method, routePath string, overrides map[string]string) goldenFixture {
	t.Helper()
	return h.captureWithQuery(t, router, method, routePath, overrides, goldenQueries[method+" "+routePath])
}

func (h *goldenHarness) captureWithQuery(t *testing.T, router http.Handler, method, routePath string, overrides map[string]string, query string) goldenFixture {
	t.Helper()
	resolve := func(p string) string {
		segs := strings.Split(p, "/")
		for i, seg := range segs {
			if named, ok := overrides[strings.TrimPrefix(seg, ":")]; ok && strings.HasPrefix(seg, ":") {
				v, found := h.named[named]
				if !found {
					t.Fatalf("%s %s: no seeded %s for :%s", method, routePath, named, strings.TrimPrefix(seg, ":"))
				}
				segs[i] = v
			}
		}
		return h.buildPath(strings.Join(segs, "/"))
	}
	target := resolve(routePath)
	if query != "" {
		query = goldenQueryParam.ReplaceAllStringFunc(query, func(param string) string {
			return strings.TrimPrefix(resolve("/"+param), "/")
		})
		target += "?" + query
	}
	req := httptest.NewRequest(method, target, nil)
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	asTheSPA(req)
	status, raw := captureGoldenHTTP(t, router, req)

	var body any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			// Not JSON (HTML error page, plain text): record it as a string so the fixture
			// still pins the response rather than silently dropping it.
			body = string(raw)
		}
	}
	normalised := normalise(body)
	if _, timeSensitive := timeSensitiveRoutes[method+" "+routePath]; timeSensitive {
		normalised = blankTimeVarying(normalised)
	}
	got := goldenFixture{
		Method: method,
		Path:   routePath,
		Status: status,
		Body:   normalised,
	}
	if codec, ok := ginjson.API.(*responseTypeCodec); ok {
		value := codec.take(raw)
		if status >= 200 && status < 300 && len(raw) != 0 {
			if types := responseNullTypes(t, body, value); types != nil {
				got.NullTypes = []*openapi.Schema{types}
			}
		}
	}
	return got
}

func seedGoldenWorkspaceTag(t *testing.T, h *goldenHarness) {
	t.Helper()
	orgName := h.buildPath("/organizations/:name")
	var workspace models.Workspace
	if err := h.db.Select("workspaces.id").
		Joins("JOIN projects ON projects.id = workspaces.project_id").
		Joins("JOIN organizations ON organizations.id = projects.organization_id").
		Where("organizations.name = ?", strings.TrimPrefix(orgName, "/organizations/")).
		Order("workspaces.name, workspaces.id").Take(&workspace).Error; err != nil {
		t.Fatalf("finding a workspace for the golden tag: %v", err)
	}
	createWorkspaceSearchRow(t, h.db, &models.TagBinding{WorkspaceID: &workspace.ID, Key: goldenWorkspaceTagKey, Value: "prod"})
}

const goldenWorkspaceChangeRequests = "/api/v2/workspaces/:id/change-requests"

func seedGoldenWorkspaceChangeRequest(t *testing.T, h *goldenHarness) {
	t.Helper()
	createWorkspaceSearchRow(t, h.db, &models.ChangeRequest{
		WorkspaceID: h.families["workspaces"],
		Subject:     "Update the network module",
		Message:     "Review the plan before applying.",
		CreatedBy:   h.userID,
	})
}

func seedGoldenTagRelationship(t *testing.T, h *goldenHarness, route string) {
	t.Helper()
	switch route {
	case "GET /api/v2/projects/:id/relationships/tag-bindings":
		projectID := uuid.MustParse(h.families["projects"])
		createWorkspaceSearchRow(t, h.db, &models.TagBinding{ProjectID: &projectID, Key: "team", Value: "platform"})
	case "GET /api/v2/workspaces/:id/relationships/tags":
		wsID := h.families["workspaces"]
		createWorkspaceSearchRow(t, h.db, &models.TagBinding{WorkspaceID: &wsID, Key: "app"})
	case "GET /api/v2/workspaces/:id/effective-tag-bindings":
		var ws models.Workspace
		if err := h.db.Select("project_id").Take(&ws, "id = ?", h.families["workspaces"]).Error; err != nil {
			t.Fatalf("finding the workspace's project: %v", err)
		}
		createWorkspaceSearchRow(t, h.db, &models.TagBinding{ProjectID: &ws.ProjectID, Key: "team", Value: "platform"})
	}
}

// --- tests ------------------------------------------------------------------

// safeMethods are the methods the harness records by default. Mutating verbs are captured
// only through their error paths (see TestGoldenErrorEnvelope), because replaying them
// against the seeded data would make every later fixture depend on test ordering.
var safeMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true}

// skipIfAuthUpstreamUnreachable skips a comparison whose recorded response encodes a reachable
// Zitadel while this environment has none.
//
// The /auth/* routes forward to the IdP, so what they return describes the IdP's answer rather than
// Stackweaver's behaviour: with Zitadel up they record 401 "unauthenticated"; with it absent the
// proxy cannot connect and answers 502. The CI Integration Tests job runs postgres and redis as its
// only services (.github/workflows/ci.yml), so it can never reproduce the recorded shape - and it
// broke main for three days after #790 widened the corpus to include them, because a path-filtered
// job skipped on every frontend-only commit in between and hid it.
//
// The fixtures stay: openapi_coverage_test.go requires every registered route to have an operation,
// and dropping them would reopen exactly the hole #790 closed. What changes is that an unreachable
// upstream SKIPS the comparison rather than failing it, which is the same distinction the tfe-compat
// harness draws - an environment that cannot answer has demonstrated nothing, and recording that as
// a regression is a lie about the code under test.
//
// It is a shared helper because there are TWO comparators over the same corpus: TestGoldenResponses
// and TestGoldenErrorEnvelope. 4d741616 guarded only the first, so the second kept failing on the
// same seven routes for the same reason - a fix applied to one of two duplicated paths, which is the
// trap CLAUDE.md names explicitly.
func skipIfAuthUpstreamUnreachable(t *testing.T, path string, got, want int) {
	t.Helper()
	if strings.HasPrefix(path, "/auth/") && got == http.StatusBadGateway && want != http.StatusBadGateway {
		t.Skipf("auth upstream unreachable (got 502, fixture records %d) - "+
			"these routes proxy to Zitadel, which this environment does not provide", want)
	}
}

type goldenOIDCEndpoint struct {
	upstreamPath string
	filename     string
}

var goldenOIDCEndpoints = map[string]goldenOIDCEndpoint{
	"GET /auth/oidc/discovery": {upstreamPath: "/.well-known/openid-configuration", filename: "discovery.json"},
	"GET /auth/oidc/keys":      {upstreamPath: "/oauth/v2/keys", filename: "keys.json"},
}

// Each OIDC read gets its own upstream and router with the normal auth proxy routes.
func buildGoldenOIDCRouter(t *testing.T, db *gorm.DB, endpoint goldenOIDCEndpoint) (*gin.Engine, *atomic.Bool) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(goldenDir, "oidc-upstream", endpoint.filename))
	if err != nil {
		t.Fatalf("read OIDC upstream fixture %s: %v", endpoint.filename, err)
	}

	requested := new(atomic.Bool)
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET "+endpoint.upstreamPath, func(w http.ResponseWriter, r *http.Request) {
		// ServeMux also dispatches HEAD to a GET handler.
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		requested.Store(true)
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(body); err != nil {
			t.Errorf("write OIDC upstream fixture %s: %v", endpoint.filename, err)
		}
	})
	server := httptest.NewServer(upstream)
	t.Cleanup(server.Close)
	proxy := v2handlers.NewAuthProxy(v2handlers.AuthProxyConfig{
		ZitadelIssuer:      "https://golden-idp.example.test",
		ZitadelInternalURL: server.URL,
		PublicAPIBaseURL:   "https://golden-api.example.test",
	})
	t.Cleanup(proxy.StopDecoyOrgIDsSweeper)
	t.Cleanup(proxy.LoginNameLimiter.Stop)

	// The OIDC proxy has no storage or Redis dependency.
	t.Setenv("STORAGE_BACKEND", "disabled")
	router, _ := routes.SetupRoutes(db, nil, nil, queue.Prepared{}, nil, nil, nil, nil, nil, nil, proxy, nil)
	return router, requested
}

func TestGoldenResponses(t *testing.T) {
	h := setupGoldenHarness(t)
	seedGoldenRunLogs(t, h)
	seedGoldenActiveExecutions(t, h.db)
	observeResponseTypes(t)
	nullTypes := map[string][]*openapi.Schema{}
	raw, err := os.ReadFile(filepath.Join(goldenDir, "routes.json"))
	switch {
	case err == nil:
		var manifest routeManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatalf("decoding the route manifest: %v", err)
		}
		for _, route := range manifest.Routes {
			nullTypes[route.Method+" "+route.Path] = route.ResponseNullTypes
		}
	case !*updateGolden || !os.IsNotExist(err):
		t.Fatalf("reading the route manifest: %v", err)
	}

	routes := h.router.Routes()
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Path == routes[j].Path {
			return routes[i].Method < routes[j].Method
		}
		return routes[i].Path < routes[j].Path
	})

	if err := os.MkdirAll(goldenDir, 0o755); err != nil {
		t.Fatalf("create golden dir: %v", err)
	}

	var captured int
	for _, rt := range routes {
		if !safeMethods[rt.Method] {
			continue
		}
		route := rt.Method + " " + rt.Path
		if _, excluded := goldenExclusions[route]; excluded {
			continue
		}
		rt := rt
		t.Run(route, func(t *testing.T) {
			switch route {
			case "GET /api/v2/organizations/:name/registry/storage", "GET /api/v2/platform/settings":
				t.Setenv("STACKWEAVER_REGISTRY_STORAGE_LIMIT", "50Gi")
				t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", "4")
				t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES_PER_ORGANIZATION", "2")
			}
			if route == goldenWorkspaceTags {
				seedGoldenWorkspaceTag(t, h)
			}
			if route == "GET "+goldenWorkspaceChangeRequests {
				seedGoldenWorkspaceChangeRequest(t, h)
			}
			seedGoldenTagRelationship(t, h, route)
			router := h.router
			endpoint, useOIDCFixture := goldenOIDCEndpoints[route]
			var requested *atomic.Bool
			if useOIDCFixture {
				router, requested = buildGoldenOIDCRouter(t, h.db, endpoint)
			}
			switch route {
			case "GET /api/v2/organizations/:name/organization-memberships":
				var team models.Team
				if err := h.db.Take(&team, "organization_id = ? AND name = ?", h.named["organization_id"], "platform-engineering").Error; err != nil {
					t.Fatalf("finding the included team to map: %v", err)
				}
				mappings := repository.NewSSOGroupRepository(h.db)
				if err := mappings.SetTeamProvider(team.ID, "golden-read-idp"); err != nil {
					t.Fatalf("mapping the included team: %v", err)
				}
				t.Cleanup(func() {
					if err := mappings.SetTeamProvider(team.ID, ""); err != nil {
						t.Errorf("clearing the fixture's provider mapping: %v", err)
					}
				})
			case "GET /api/v2/organizations/:name/ansible-config",
				"GET /api/v2/organizations/:name/ansible-config/effective",
				"GET /api/v2/projects/:id/ansible-config":
				recordGoldenRead(t, captureAnsibleConfigRead(t, h, rt.Path), nullTypes)
				return
			case "GET /api/v2/organizations/:name/ansible/notification-templates":
				// The demo seed has no channels. Record one so the reference has a resource schema.
				channel := models.AnsibleNotificationTemplate{
					OrganizationID: uuid.MustParse(h.named["organization_id"]),
					Name:           "Recording webhook",
					Type:           models.NotificationTypeWebhook,
					Config:         datatypes.JSON(`{"url":"https://hooks.example.test/deploys"}`),
				}
				if err := h.db.Create(&channel).Error; err != nil {
					t.Fatalf("seeding a notification template: %v", err)
				}
			case "GET /api/v2/projects/:id/ansible/job-templates":
				// The default project has no job templates. Record one from a project that does.
				var template models.AnsibleJobTemplate
				if err := h.db.Select("project_id").Take(&template, "id = ?", h.families["job-templates"]).Error; err != nil {
					t.Fatalf("finding the seeded job template's project: %v", err)
				}
				h.named["recording_template_project_id"] = template.ProjectID.String()
				got := h.captureWithQuery(t, router, rt.Method, rt.Path, map[string]string{"id": "recording_template_project_id"}, "page[size]=1")
				recordGoldenRead(t, got, nullTypes)
				return
			case "GET /api/v2/workspaces/:id/effective-team-access", "GET /api/v2/projects/:id/effective-team-access":
				recordGoldenRead(t, captureEffectiveTeamAccess(t, h, rt.Path), nullTypes)
				return
			case "GET /api/v2/projects/:id/varsets", "GET /api/v2/workspaces/:id/varsets", "GET /api/v2/workspaces/:id/all-vars":
				fixture := seedTFEReadTarget(t, h.db, h.userID)
				recordGoldenRead(t, fixture.capture(t, h, router, rt.Path), nullTypes)
				return
			}
			got := h.capture(t, router, rt.Method, rt.Path)
			if route == "GET /api/v2/runs/:id/placement" {
				workspace := h.families["workspaces"]
				first := &models.Run{WorkspaceID: workspace, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPlanned}
				next := &models.Run{WorkspaceID: workspace, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPending}
				for _, run := range []*models.Run{first, next} {
					if err := h.db.Create(run).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := h.db.Delete(&models.Run{}, "id = ?", run.ID).Error; err != nil {
							t.Error(err)
						}
					})
				}
				h.named["recording_queued_run_id"] = next.ID
				variant := h.captureWith(t, router, rt.Method, rt.Path, map[string]string{"id": "recording_queued_run_id"})
				if variant.Status != http.StatusOK {
					t.Fatalf("reading queued placement = HTTP %d, want 200", variant.Status)
				}
				got.Variants = append(got.Variants, variant.Body)
				got.NullTypes = append(got.NullTypes, variant.NullTypes...)
			}
			if route == "GET /api/v2/ansible/jobs/:id" {
				var template models.AnsibleJobTemplate
				if err := h.db.Take(&template, "id = ?", h.families["job-templates"]).Error; err != nil {
					t.Fatalf("reading the template for the inventory launch: %v", err)
				}
				// The job keeps the sync's identifier even if the history row is gone.
				job := models.AnsibleJob{
					ProjectID: template.ProjectID, InventoryID: template.InventoryID, PlaybookID: &template.PlaybookID,
					TemplateID: &template.ID, Name: "inventory change", JobType: models.AnsibleJobTypeRun,
					LaunchType: models.JobLaunchInventoryChange, TriggerInventorySyncID: new(uuid.New()), Status: models.AnsibleJobStatusSuccessful,
				}
				if err := h.db.Create(&job).Error; err != nil {
					t.Fatalf("seeding the inventory change job: %v", err)
				}
				t.Cleanup(func() {
					if err := h.db.Delete(&job).Error; err != nil {
						t.Error(err)
					}
				})
				const variantID = "recording_inventory_change_job_id"
				h.named[variantID] = job.ID.String()
				variant := h.captureWith(t, router, rt.Method, rt.Path, map[string]string{"id": variantID})
				if variant.Status != http.StatusOK {
					t.Fatalf("reading the job an inventory change launched = HTTP %d, want 200", variant.Status)
				}
				got.Variants = append(got.Variants, variant.Body)
				got.NullTypes = append(got.NullTypes, variant.NullTypes...)
			}
			if route == "GET /api/v2/runs/:id" {
				run := &models.Run{ID: h.families["runs"]}
				t.Cleanup(func() {
					if err := h.db.Model(run).UpdateColumn("engine_version", "").Error; err != nil {
						t.Error(err)
					}
				})
				if err := h.db.Model(run).UpdateColumn("engine_version", "1.9.2").Error; err != nil {
					t.Fatal(err)
				}
				variant := h.capture(t, router, rt.Method, rt.Path)
				if variant.Status != http.StatusOK {
					t.Fatalf("run with a decided engine version = HTTP %d, want 200", variant.Status)
				}
				got.Variants = append(got.Variants, variant.Body)
			}
			if route == "GET /api/v2/runs/:id" || route == "GET /api/v2/task-stages/:id" {
				var variant goldenFixture
				if route == "GET /api/v2/runs/:id" {
					var stage models.TaskStage
					if err := h.db.Select("run_id").Take(&stage, "id = ?", h.families["task-stages"]).Error; err != nil {
						t.Fatal(err)
					}
					const runWithTaskStage = "run-with-task-stage"
					h.named[runWithTaskStage] = stage.RunID
					variant = h.captureWithQuery(t, router, rt.Method, rt.Path, map[string]string{"id": runWithTaskStage}, "include=task_stages")
				} else {
					variant = h.captureWithQuery(t, router, rt.Method, rt.Path, nil, "include=task_results,policy_evaluations")
				}
				if variant.Status != http.StatusOK {
					t.Fatalf("including run task relationships = HTTP %d, want 200", variant.Status)
				}
				got.Variants = append(got.Variants, variant.Body)
				got.NullTypes = append(got.NullTypes, variant.NullTypes...)
			}
			if route == "GET /api/v2/organizations/:name/runs/queue" {
				var stage models.TaskStage
				if err := h.db.Select("run_id").Take(&stage, "id = ?", h.families["task-stages"]).Error; err != nil {
					t.Fatal(err)
				}
				var run models.Run
				if err := h.db.Select("id", "status").Take(&run, "id = ?", stage.RunID).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := h.db.Model(&run).UpdateColumn("status", run.Status).Error; err != nil {
						t.Error(err)
					}
				})
				if err := h.db.Model(&models.Run{ID: run.ID}).UpdateColumn("status", models.RunStatusPending).Error; err != nil {
					t.Fatal(err)
				}
				variant := h.capture(t, router, rt.Method, rt.Path)
				if variant.Status != http.StatusOK {
					t.Fatalf("reading the populated run queue = HTTP %d, want 200", variant.Status)
				}
				got.Variants = append(got.Variants, variant.Body)
				got.NullTypes = append(got.NullTypes, variant.NullTypes...)
			}
			if route == "GET /api/v2/workspaces/:id/effective-settings" {
				var workspace models.Workspace
				if err := h.db.Select("id", "tofu_version").Take(&workspace, "id = ?", h.families["workspaces"]).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := h.db.Model(&workspace).UpdateColumn("tofu_version", workspace.TofuVersion).Error; err != nil {
						t.Error(err)
					}
				})
				// Record both nullable members with a value and with null.
				for _, setting := range []string{"~> 1.9.0", "~> 99.0"} {
					if err := h.db.Model(&models.Workspace{}).Where("id = ?", workspace.ID).UpdateColumn("tofu_version", setting).Error; err != nil {
						t.Fatal(err)
					}
					variant := h.captureWith(t, router, rt.Method, rt.Path, nil)
					if variant.Status != http.StatusOK {
						t.Fatalf("effective settings for %q = %d, want 200", setting, variant.Status)
					}
					got.Variants = append(got.Variants, variant.Body)
				}
			}
			if useOIDCFixture {
				observed := requested.Load()
				if !observed || got.Status != http.StatusOK {
					t.Fatalf("OIDC upstream fixture %s: request observed = %t, response status = %d, want observed request and 200", endpoint.upstreamPath, observed, got.Status)
				}
				body, ok := got.Body.(map[string]any)
				if !ok || len(body) == 0 {
					t.Fatalf("OIDC upstream fixture %s: expected a nonempty JSON object in the response", endpoint.upstreamPath)
				}
			}
			recordGoldenRead(t, got, nullTypes)
		})
		captured++
	}

	if *updateGolden {
		writeRouteManifest(t, routes, nullTypes)
	}

	if captured == 0 {
		t.Fatal("captured no routes - the router did not build, or every route was excluded")
	}
	t.Logf("captured %d safe-method routes", captured)
}

// captureAnsibleConfigRead records both views of the file for the generated response schema.
func captureAnsibleConfigRead(t *testing.T, h *goldenHarness, path string) goldenFixture {
	t.Helper()
	orgID := uuid.MustParse(h.named["organization_id"])
	config := models.AnsibleConfig{
		OrganizationID: &orgID,
		ConfigContent:  "[defaults]\nforks = 10\nremote_user = fixture\n",
		CreatedByID:    h.userID,
		UpdatedByID:    h.userID,
	}
	if strings.HasPrefix(path, "/api/v2/projects/") {
		projectID := uuid.MustParse(h.families["projects"])
		config.OrganizationID, config.ProjectID = nil, &projectID
	}
	if err := h.db.Create(&config).Error; err != nil {
		t.Fatalf("seeding the Ansible configuration: %v", err)
	}
	t.Cleanup(func() {
		if err := h.db.Delete(&config).Error; err != nil {
			t.Error(err)
		}
	})
	keys := apikey.NewService(repository.NewAPIKeyRepository(h.db), repository.NewOrganizationRepository(h.db),
		repository.NewProjectRepository(h.db), repository.NewTeamRepository(h.db))
	_, readToken, err := keys.CreateAPIKey(h.userID, "config-reader-"+uuid.NewString(), []string{"org:" + orgID.String() + ":read"}, nil)
	if err != nil {
		t.Fatalf("creating the read-only token: %v", err)
	}
	reader := *h
	reader.token = readToken
	got := h.capture(t, h.router, http.MethodGet, path)
	masked := reader.capture(t, h.router, http.MethodGet, path)
	if got.Status != http.StatusOK || masked.Status != http.StatusOK {
		t.Fatalf("reading config: original HTTP %d (%v), masked HTTP %d (%v)", got.Status, got.Body, masked.Status, masked.Body)
	}
	got.Variants = append(got.Variants, masked.Body)
	got.NullTypes = append(got.NullTypes, masked.NullTypes...)
	return got
}

// recordGoldenRead records or compares one fixture. nullTypes holds the manifest's types of the members
// recorded as null, by route; a caller that does not own the manifest passes nil.
func recordGoldenRead(t *testing.T, got goldenFixture, nullTypes map[string][]*openapi.Schema) {
	t.Helper()
	path := filepath.Join(goldenDir, fixtureName(got.Method, got.Path))

	if *updateGolden {
		buf, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		if err := os.WriteFile(path, append(buf, '\n'), 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		if nullTypes != nil {
			nullTypes[got.Method+" "+got.Path] = got.NullTypes
		}
		return
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden fixture %s - run with -args -update to record it: %v", path, err)
	}
	var want goldenFixture
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("parse fixture %s: %v", path, err)
	}

	if _, useOIDCFixture := goldenOIDCEndpoints[got.Method+" "+got.Path]; !useOIDCFixture {
		skipIfAuthUpstreamUnreachable(t, got.Path, got.Status, want.Status)
	}

	if got.Status != want.Status {
		t.Errorf("status changed: got %d, want %d", got.Status, want.Status)
	}
	// Deep equality on parsed values: key order may move, nothing else may.
	if !reflect.DeepEqual(got.Body, want.Body) {
		gotJSON, _ := json.MarshalIndent(got.Body, "", "  ")
		wantJSON, _ := json.MarshalIndent(want.Body, "", "  ")
		t.Errorf("response body changed\n--- want ---\n%s\n--- got ---\n%s", wantJSON, gotJSON)
	}
	if !reflect.DeepEqual(got.Variants, want.Variants) {
		gotJSON, _ := json.MarshalIndent(got.Variants, "", "  ")
		wantJSON, _ := json.MarshalIndent(want.Variants, "", "  ")
		t.Errorf("variant bodies changed\n--- want ---\n%s\n--- got ---\n%s", wantJSON, gotJSON)
	}
	if nullTypes == nil {
		return
	}
	gotTypes, err := json.Marshal(got.NullTypes)
	if err != nil {
		t.Fatalf("marshalling observed response types: %v", err)
	}
	wantTypes, err := json.Marshal(nullTypes[got.Method+" "+got.Path])
	if err != nil {
		t.Fatalf("marshalling committed response types: %v", err)
	}
	if string(gotTypes) != string(wantTypes) {
		t.Errorf("response null types changed\nwant %s\n got %s", wantTypes, gotTypes)
	}
}

// unseededFamilies are resource families the demo seeder does not create, so their routes are
// recorded at their not-found path. That is still a real fixture - it pins the shared error
// envelope, which this migration replaces with a single type - but it does not pin the
// resource payload, so the list is written down rather than left to be discovered.
//
// Shrinking this list is how Ansible-workflow, task and registry-provider payload coverage
// improves; it needs the seeder to create those resources, not a change here.
// Every entry here is a deliberate honesty boundary, not a backlog (#758). Each of these
// resources implies an artefact the seeder cannot create: a state version implies a completed
// apply with state in object storage, a configuration version an uploaded archive, and a plan a
// runner execution with output in storage. A row without the artefact produces a payload no real
// deployment serves, and a fixture pinning a fiction is worse than one pinning a 404 - it reads
// as coverage. A VCS connection is seeded only for the reads the database answers alone
// (seedVCSConnection); the ones that ask the provider keep their not-found path.
var unseededFamilies = []string{
	"preparations",
	"state-versions",
	"state-version-outputs",
	"configuration-versions",
	"plans",
	"applies",
}

// TestGoldenFamiliesResolve fails when a family the harness claims to resolve has no seeded
// row. Without it, a seeder change could silently drop a whole family to its not-found path
// and the suite would still be green: 193 fixtures, quietly covering far less than before.
// This is the difference between enforcing coverage and reporting it.
func TestGoldenFamiliesResolve(t *testing.T) {
	h := setupGoldenHarness(t)

	var missing []string
	for family, table := range familyTables {
		if _, ok := h.families[family]; !ok {
			missing = append(missing, fmt.Sprintf("%s (table %s has no rows)", family, table))
		}
	}
	// The other direction (#758 AC2): a family listed as unseedable that actually has rows is a
	// stale honesty boundary - either the seeder grew support and the list was not updated, or
	// the entry never belonged. Both mean the 404 fixtures under it are hiding real coverage.
	unseedableTables := map[string]string{
		"state-versions":         "state_versions",
		"state-version-outputs":  "state_version_outputs",
		"configuration-versions": "configuration_versions",
	}
	for _, fam := range unseededFamilies {
		table, known := unseedableTables[fam]
		if !known {
			continue // no backing table to check (plans, applies)
		}
		var n int64
		if err := h.db.Table(table).Count(&n).Error; err == nil && n > 0 {
			missing = append(missing, fmt.Sprintf("%s is listed as unseedable but %s has %d row(s)", fam, table, n))
		}
	}

	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%d resource famil(ies) the harness claims to resolve are unseeded, so their routes "+
			"record only the not-found path and the migration would touch their payloads blind:\n  %s\n\n"+
			"Either seed them in cmd/demoseed or move them to unseededFamilies with a reason.",
			len(missing), strings.Join(missing, "\n  "))
	}
	t.Logf("resolved %d/%d resource families; %d known-unseeded families recorded at their not-found path",
		len(h.families)-1, len(familyTables), len(unseededFamilies))
}

// TestGoldenErrorEnvelopeComplete is #757's regression guard: every recorded error body on a
// surface Stackweaver defines must carry the full JSON:API envelope - non-empty status, title
// and detail on every member of `errors`.
//
// Before the convergence there were four shapes, and which one a client got depended on which
// endpoint it called: 43 responses carried only a detail, 85 carried a bare {"error"}, five
// had no title, four spelled the status as a number under a different key.
//
// What this test can and cannot say. It reads the committed fixtures, so it is exactly as
// wide as what TestGoldenErrorEnvelope records, and that is one response per mutating route:
// for most routes the org wall's 404 in front of the handler, for the routes in
// goldenErrorOverrides and the parameter-less ones the handler's own bind failure. It does not
// see a handler's other error sites or any error of a GET route. It passed for a month over a
// corpus that held none of the 77 flat bodies four Ansible handlers were still writing (#857).
// The guard for the code is that the helpers which wrote the flat body no longer exist, so
// nothing can call them; this test guards the recorded corpus against a shape reinvented
// inline, and it rejects a body that mixes both shapes or has no body at all.
//
// Exempt by external specification, not by choice: the OAuth endpoints (RFC 6749 fixes their
// error body, and terraform login parses it) and the registry protocol (an array of plain
// strings, per HashiCorp's API docs, parsed by terraform init).
func TestGoldenErrorEnvelopeComplete(t *testing.T) {
	violations := envelopeWalk(t, goldenDir, goldenListed(t))
	if len(violations) > 0 {
		t.Errorf("%d recorded error response(s) do not carry the full JSON:API envelope:\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

// envelopeWalk returns the envelope violations of every fixture under dir: the per-route
// fixtures in dir and dir/errors, and the named error cases in dir/errors/cases, which it
// reads through the errorcases loader so their numbers keep their exact text.
func envelopeWalk(t *testing.T, dir string, listed errorcases.Listed) []string {
	t.Helper()
	var violations []string
	for _, d := range []string{dir, filepath.Join(dir, "errors")} {
		entries, err := os.ReadDir(d)
		if err != nil {
			t.Fatalf("read %s: %v", d, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || e.Name() == "routes.json" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(d, e.Name()))
			if err != nil {
				t.Fatalf("read %s: %v", e.Name(), err)
			}
			var fx goldenFixture
			if err := json.Unmarshal(raw, &fx); err != nil {
				t.Fatalf("parse %s: %v", e.Name(), err)
			}
			violations = append(violations, envelopeViolations(fx)...)
		}
	}
	cases, err := errorcases.LoadDir(filepath.Join(dir, errorcases.Dir), listed)
	if err != nil {
		t.Fatalf("load the named error cases: %v", err)
	}
	for _, c := range cases {
		violations = append(violations, envelopeViolations(goldenFixture{Method: c.Method, Path: c.Path, Status: c.Status, Body: c.Body})...)
	}
	sort.Strings(violations)
	return violations
}

// goldenListed reports whether a route is in the committed route manifest.
func goldenListed(t *testing.T) errorcases.Listed {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(goldenDir, "routes.json"))
	if err != nil {
		t.Fatalf("read the route manifest: %v", err)
	}
	var man routeManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatalf("parse the route manifest: %v", err)
	}
	routes := make(map[string]bool, len(man.Routes))
	for _, r := range man.Routes {
		routes[r.Method+" "+r.Path] = true
	}
	return func(method, path string) bool { return routes[method+" "+path] }
}

// TestGoldenErrorEnvelopeReadsCaseNumbersExactly walks a directory holding one named case
// whose meta carries a number outside the float64 range. A plain json.Unmarshal of that file
// would stop the walk with a parse error; the errorcases loader keeps the number as text.
func TestGoldenErrorEnvelopeReadsCaseNumbersExactly(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, errorcases.Dir), 0o750); err != nil {
		t.Fatal(err)
	}
	const route = "/api/v2/ansible/inventories/:id/hosts"
	file := `{"method":"POST","path":"` + route + `","case":"constructed-inventory","summary":"s","status":409,` +
		`"body":{"errors":[{"status":"409","title":"Conflict","meta":{"size":1e400}}]}}`
	name := errorcases.CaseFileName("POST", route, "constructed-inventory")
	if err := os.WriteFile(filepath.Join(dir, errorcases.Dir, name), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := envelopeWalk(t, dir, goldenListed(t)); len(v) != 0 {
		t.Fatalf("violations = %v, want none", v)
	}
}

// TestGoldenErrorEnvelopeGuard feeds envelopeViolations the shapes it exists to reject. The
// committed corpus holds none of them, so without this the guard's rejections would be
// asserted by nothing: a check that has never failed proves nothing.
func TestGoldenErrorEnvelopeGuard(t *testing.T) {
	envelope := map[string]any{"errors": []any{map[string]any{"status": "400", "title": "Bad Request", "detail": "x"}}}
	hybrid := map[string]any{"errors": envelope["errors"], "error": "x"}

	cases := []struct {
		name string
		fx   goldenFixture
		want string // a substring of the single violation, or "" for none
	}{
		{"a complete envelope passes", goldenFixture{Method: "POST", Path: "/api/v2/x", Status: 400, Body: envelope}, ""},
		{"a success body is not inspected", goldenFixture{Method: "GET", Path: "/api/v2/x", Status: 200, Body: map[string]any{"error": "x"}}, ""},
		{"a flat error body", goldenFixture{Method: "POST", Path: "/api/v2/x", Status: 400, Body: map[string]any{"error": "x"}}, "top-level error key"},
		{"both shapes in one body", goldenFixture{Method: "POST", Path: "/api/v2/x", Status: 400, Body: hybrid}, "top-level error key"},
		{"no body at all", goldenFixture{Method: "POST", Path: "/api/v2/x", Status: 500, Body: nil}, "no body"},
		{"a body that is not an object", goldenFixture{Method: "POST", Path: "/api/v2/x", Status: 400, Body: "nope"}, "not an object"},
		{"the RFC 6749 surface keeps its flat body", goldenFixture{Method: "POST", Path: "/api/v2/oauth/token", Status: 400, Body: map[string]any{"error": "invalid_grant"}}, ""},
		{"the auth proxy keeps Zitadel's bodies", goldenFixture{Method: "POST", Path: "/auth/oidc/end-session", Status: 400, Body: map[string]any{"error": "invalid_request"}}, ""},
		{"the registry protocol may answer without a body", goldenFixture{Method: "GET", Path: "/v1/modules/:namespace", Status: 404, Body: nil}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := envelopeViolations(tc.fx)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("violations = %v, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], tc.want) {
				t.Fatalf("violations = %v, want exactly one containing %q", got, tc.want)
			}
		})
	}
}

// envelopeViolations returns what is wrong with one recorded response, or nothing: for a
// non-exempt fixture at status 400 or above the body must be an object whose only error
// vocabulary is a non-empty `errors` array of objects with status and title.
func envelopeViolations(fx goldenFixture) []string {
	exempt := func(path string) bool {
		return strings.HasPrefix(path, "/v1/") ||
			strings.HasPrefix(path, "/v2/") || // registry download summaries share the protocol
			strings.Contains(path, "/oauth/") ||
			// The auth proxy is deliberately not JSON:API. routes.go says so where it mounts
			// these: "NOT under /api/v2/* - responses use Zitadel's v2 API shape, not JSON:API"
			// (DR-5). They pass Zitadel's own error bodies through - {code, details, message},
			// or {error, error_description} on the OIDC endpoints - because the custom login UI
			// is written against Zitadel's shapes. Rewrapping them in a JSON:API envelope would
			// be a breaking change to that client for the sake of a rule these routes were
			// never under.
			//
			// This exemption arrived with #790, which widened the harness to mount the router
			// production mounts rather than only its v2 half. The rule did not change; the
			// corpus it is applied to did, so its scope had to be stated rather than implied.
			strings.HasPrefix(path, "/auth/")
	}

	if fx.Status < 400 || exempt(fx.Path) {
		return nil
	}
	where := fmt.Sprintf("%s %s (%d)", fx.Method, fx.Path, fx.Status)

	// An error with no body at all tells a client nothing, and the "no errors array" check
	// below cannot see it: there is no object to look in.
	if fx.Body == nil {
		return []string{where + ": no body"}
	}
	body, ok := fx.Body.(map[string]any)
	if !ok {
		return []string{where + ": error body is not an object"}
	}
	// Checked before the errors array on purpose. A body carrying both `errors` and a flat
	// `error` would satisfy every check below while still feeding a client that reads the
	// flat key, so the flat key is a violation whatever sits beside it.
	if _, flat := body["error"]; flat {
		return []string{fmt.Sprintf("%s: top-level error key (members: %v)", where, keysOf(body))}
	}
	errs, ok := body["errors"].([]any)
	if !ok || len(errs) == 0 {
		return []string{fmt.Sprintf("%s: no errors array (members: %v)", where, keysOf(body))}
	}

	var violations []string
	for _, el := range errs {
		obj, ok := el.(map[string]any)
		if !ok {
			violations = append(violations, where+": errors element is not an object")
			continue
		}
		// status and title are required; detail is optional per the JSON:API spec,
		// and the title-only class (WriteErrorNoDetail, 117 sites) is legitimate.
		// What is NOT allowed is a detail key that is present but empty - that is a
		// bug, not brevity.
		for _, member := range []string{"status", "title"} {
			if v, _ := obj[member].(string); v == "" {
				violations = append(violations, fmt.Sprintf("%s: %s missing or empty", where, member))
			}
		}
		if v, present := obj["detail"]; present {
			if str, _ := v.(string); str == "" {
				violations = append(violations, where+": detail present but empty")
			}
		}
	}
	return violations
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestGoldenExclusionsAreLive fails on an exclusion that matches no registered route.
//
// This is not pedantry: the first version of goldenExclusions named
// "GET /api/v2/runs/:run_id/logs" while the route is registered as ":id", so the entry
// silently excluded nothing, the handler ran, and its panic destroyed a whole recording pass.
// A stale exclusion is worse than no exclusion, because it reads as deliberate coverage.
func TestGoldenExclusionsAreLive(t *testing.T) {
	h := setupGoldenHarness(t)

	registered := map[string]bool{}
	for _, rt := range h.router.Routes() {
		registered[rt.Method+" "+rt.Path] = true
	}

	var stale []string
	for key := range goldenExclusions {
		if !registered[key] {
			stale = append(stale, key)
		}
	}
	// Same standard for the time-sensitive list: an entry naming no real route silently
	// normalises nothing while reading as a deliberate decision.
	for key := range timeSensitiveRoutes {
		if !registered[key] {
			stale = append(stale, key+"  (timeSensitiveRoutes)")
		}
	}
	for key := range goldenQueries {
		if !registered[key] {
			stale = append(stale, key+"  (goldenQueries)")
		}
	}
	// A stale override is the quietest of the four: the route would fall back to the default
	// recording, the wall's 404, and the fixture would still look like coverage.
	for key := range goldenErrorOverrides {
		if !registered[key] {
			stale = append(stale, key+"  (goldenErrorOverrides)")
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("%d exclusion(s) match no registered route, so they exclude nothing:\n  %s",
			len(stale), strings.Join(stale, "\n  "))
	}
}

// routeManifest is the authoritative list of what the router serves, written alongside the
// fixtures so the OpenAPI generator does not have to re-derive it by parsing Go source.
//
// It comes from r.Routes() rather than a static scan, which makes it the same authority the
// coverage gate uses. A generator working from a second, weaker inventory would quietly
// document a different API than the one running.
type routeManifest struct {
	Routes []routeManifestEntry `json:"routes"`
}

type routeManifestEntry struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Excluded string `json:"excluded,omitempty"`
	Mutating bool   `json:"mutating"`
	// Handler is the function gin runs last for the route, as gin names it.
	Handler string `json:"handler"`
	// Query is the query parameters that handler reads, taken from its source by the pass in
	// query_extract_test.go (#869). QueryForwarded marks a route that hands its query string on
	// unread, so its parameters are whatever the system behind it accepts.
	Query          []string `json:"query,omitempty"`
	QueryForwarded bool     `json:"query_forwarded,omitempty"`
	// ResponseNullTypes come from the Go values that produced the successful recordings.
	ResponseNullTypes []*openapi.Schema `json:"response_null_types,omitempty"`
}

// backendModuleDir is the backend module's root, from this package's directory.
const backendModuleDir = "../../../.."

// routeQueries reads every route's query parameters from its handler's source.
//
// It fails on anything the pass cannot attribute: a handler name that resolves to no function, a
// read with no literal name and no rule, a call it cannot follow, and a rule nothing reaches any
// more. Each of those would otherwise be a parameter missing from the document, or one declared
// for a handler that stopped reading it, with nothing to notice.
func routeQueries(t *testing.T, routes gin.RoutesInfo) map[string]routeQuery {
	t.Helper()
	e, err := loadQueryExtractor(backendModuleDir, "./...")
	if err != nil {
		t.Fatalf("read the handlers' source: %v", err)
	}
	out := make(map[string]routeQuery, len(routes))
	used := map[string]bool{}
	var problems []string
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		q, routeProblems := e.forRoute(rt.Method, rt.Path, rt.Handler, used)
		for _, p := range routeProblems {
			problems = append(problems, key+": "+p)
		}
		out[key] = q
	}
	for rule := range queryRules {
		if !used[rule] {
			problems = append(problems, "the query rule for "+rule+" applies to no route; the site it described is gone")
		}
	}
	for route := range queryRouteRules {
		if !used[route] {
			problems = append(problems, "the query rule for route "+route+" matches no registered route")
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("%d problem(s) reading query parameters from the handlers:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	return out
}

func writeRouteManifest(t *testing.T, routes gin.RoutesInfo, nullTypes map[string][]*openapi.Schema) {
	t.Helper()
	queries := routeQueries(t, routes)
	m := routeManifest{}
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		q := queries[key]
		m.Routes = append(m.Routes, routeManifestEntry{
			Method:            rt.Method,
			Path:              rt.Path,
			Excluded:          goldenExclusions[key],
			Mutating:          !safeMethods[rt.Method],
			Handler:           rt.Handler,
			Query:             q.Names,
			QueryForwarded:    q.Forwarded,
			ResponseNullTypes: nullTypes[key],
		})
	}
	sort.Slice(m.Routes, func(i, j int) bool {
		if m.Routes[i].Path == m.Routes[j].Path {
			return m.Routes[i].Method < m.Routes[j].Method
		}
		return m.Routes[i].Path < m.Routes[j].Path
	})
	buf, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal route manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(goldenDir, "routes.json"), append(buf, '\n'), 0o644); err != nil {
		t.Fatalf("write route manifest: %v", err)
	}
	t.Logf("wrote route manifest with %d routes", len(m.Routes))
}

// TestGoldenErrorEnvelope records the error-path response of every mutating route.
//
// Replaying real mutations against the seeded data would make each fixture depend on the order
// the previous ones ran in, and would destroy the resources the GET fixtures describe. So by
// default every path parameter is set to a non-existent identifier and the body is an empty
// object. What that records depends on the route. Where a path parameter names a resource, the
// org wall fails to resolve it for the harness's API-key identity and answers 404 itself: the
// handler never runs, and the fixture pins the wall's envelope. Where there is no such
// parameter the handler runs, and usually rejects the empty document. A handful of routes
// accept it and answer 200 or 201 (their fixtures say so), which is why this test has a
// database of its own.
//
// goldenErrorOverrides opts single routes out of the default so that the handler's own bind
// failure is what gets recorded; see the comment there for why the list is short.
//
// That envelope is not a consolation prize. AC2 replaces 632 hand-built error payloads with one
// shared type, and this fixture set is what proves that substitution changed nothing. It runs
// against its own freshly seeded database so a mutation that slips through cannot contaminate
// the response fixtures.
func TestGoldenErrorEnvelope(t *testing.T) {
	h := setupGoldenHarness(t)

	dir := filepath.Join(goldenDir, "errors")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("create error fixture dir: %v", err)
	}

	routes := h.router.Routes()
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Path == routes[j].Path {
			return routes[i].Method < routes[j].Method
		}
		return routes[i].Path < routes[j].Path
	})

	var captured int
	for _, rt := range routes {
		if safeMethods[rt.Method] {
			continue
		}
		if _, excluded := goldenExclusions[rt.Method+" "+rt.Path]; excluded {
			continue
		}
		rt := rt
		t.Run(rt.Method+" "+rt.Path, func(t *testing.T) {
			got := h.captureError(t, rt.Method, rt.Path)
			path := filepath.Join(dir, fixtureName(rt.Method, rt.Path))

			if *updateGolden {
				buf, err := json.MarshalIndent(got, "", "  ")
				if err != nil {
					t.Fatalf("marshal fixture: %v", err)
				}
				if err := os.WriteFile(path, append(buf, '\n'), 0o644); err != nil {
					t.Fatalf("write fixture: %v", err)
				}
				return
			}

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("missing error fixture %s - run with -args -update to record it: %v", path, err)
			}
			var want goldenFixture
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatalf("parse fixture %s: %v", path, err)
			}

			skipIfAuthUpstreamUnreachable(t, rt.Path, got.Status, want.Status)

			if got.Status != want.Status {
				t.Errorf("status changed: got %d, want %d", got.Status, want.Status)
			}
			if !reflect.DeepEqual(got.Body, want.Body) {
				gotJSON, _ := json.MarshalIndent(got.Body, "", "  ")
				wantJSON, _ := json.MarshalIndent(want.Body, "", "  ")
				t.Errorf("error envelope changed\n--- want ---\n%s\n--- got ---\n%s", wantJSON, gotJSON)
			}
		})
		captured++
	}
	t.Logf("captured %d mutating routes at their error path", captured)
}

// TestGoldenCoverage is the "nothing is skipped" gate. Every route the router registers must
// be covered by a fixture or named in goldenExclusions. A route that is neither would
// refactor with no safety net while the suite still reported green.
func TestGoldenCoverage(t *testing.T) {
	h := setupGoldenHarness(t)

	var uncovered []string
	for _, rt := range h.router.Routes() {
		key := rt.Method + " " + rt.Path
		if _, excluded := goldenExclusions[key]; excluded {
			continue
		}
		if safeMethods[rt.Method] {
			if _, err := os.Stat(filepath.Join(goldenDir, fixtureName(rt.Method, rt.Path))); err != nil {
				uncovered = append(uncovered, key+"  (no fixture)")
			}
			continue
		}
		// Mutating verbs are covered by the error-envelope fixture set.
		if _, err := os.Stat(filepath.Join(goldenDir, "errors", fixtureName(rt.Method, rt.Path))); err != nil {
			uncovered = append(uncovered, key+"  (no error-path fixture)")
		}
	}
	sort.Strings(uncovered)

	if len(uncovered) > 0 {
		t.Errorf("%d registered route(s) have neither a fixture nor a named exclusion - "+
			"the typed-response migration would touch them with no safety net:\n  %s",
			len(uncovered), strings.Join(uncovered, "\n  "))
	}
}

var _ = time.Now // retained for fixture timestamp work in later phases
