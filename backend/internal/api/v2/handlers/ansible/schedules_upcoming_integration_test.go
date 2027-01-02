// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The upcoming-runs reads and the preview (the Schedules spec, S1 and S3; AC-02 to AC-05) against
// a real database. The run arithmetic itself is unit-tested in core/services/ansible
// (schedule_upcoming_test.go); these cases pin the HTTP contract: the documents, the stored
// timing, the organization boundary, permissions and every 400.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleUpcoming

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

type upcomingDoc struct {
	Meta struct {
		UpcomingRuns UpcomingJSON `json:"upcoming-runs"`
	} `json:"meta"`
	Errors []struct {
		Detail string `json:"detail"`
	} `json:"errors"`
}

type upcomingListDoc struct {
	Meta struct {
		UpcomingRuns map[string]UpcomingJSON `json:"upcoming-runs"`
	} `json:"meta"`
}

func (f *errorEnvelopeFixture) get(t *testing.T, path string, user uuid.UUID) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Test-User", user.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// setTiming writes a schedule's timing straight into its row, past the service's validation.
func (f *errorEnvelopeFixture) setTiming(t *testing.T, id string, updates map[string]any) {
	t.Helper()
	if err := f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		t.Fatalf("updating schedule %s: %v", id, err)
	}
}

func decodeUpcoming(t *testing.T, rec *httptest.ResponseRecorder) upcomingDoc {
	t.Helper()
	var doc upcomingDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body.String(), err)
	}
	return doc
}

func TestScheduleUpcoming_SingleRead(t *testing.T) {
	f := setupErrorEnvelope(t)
	now := time.Now().UTC()

	t.Run("instants are UTC and a run at the end date is the last", func(t *testing.T) {
		end := now.Truncate(time.Hour).Add(3 * time.Hour)
		f.setTiming(t, f.scheduleID, map[string]any{"cron_expression": "0 * * * *", "timezone": "Europe/Brussels", "end_date_time": end, "next_run_at": nil})
		rec := f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs?count=20", f.owner.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"data"`) {
			t.Errorf("a meta-only document carries data: %s", rec.Body.String())
		}
		doc := decodeUpcoming(t, rec)
		runs := doc.Meta.UpcomingRuns.Runs
		if len(runs) != 3 || runs[2].At != end.Format(time.RFC3339) {
			t.Fatalf("runs %+v, want three ending at %s", runs, end.Format(time.RFC3339))
		}
		for _, r := range runs {
			if !strings.HasSuffix(r.At, "Z") || r.Adjustment != nil || r.Slot != nil {
				t.Errorf("run %+v: want a Z instant, null adjustment and no slot", r)
			}
		}
		for _, c := range doc.Meta.UpcomingRuns.ClockChanges {
			if !strings.HasSuffix(c.At, "Z") {
				t.Errorf("clock change %+v does not end in Z", c)
			}
		}
		if doc.Meta.UpcomingRuns.Rule != "elapsed" || doc.Meta.UpcomingRuns.Truncated != nil {
			t.Errorf("rule %q truncated %v", doc.Meta.UpcomingRuns.Rule, doc.Meta.UpcomingRuns.Truncated)
		}
	})

	t.Run("a run exactly at the start date counts", func(t *testing.T) {
		start := now.Truncate(time.Hour).Add(5 * time.Hour)
		f.setTiming(t, f.scheduleID, map[string]any{"cron_expression": "0 * * * *", "timezone": "UTC", "start_date_time": start, "end_date_time": nil, "next_run_at": nil})
		doc := decodeUpcoming(t, f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs?count=1", f.owner.ID))
		if len(doc.Meta.UpcomingRuns.Runs) != 1 || doc.Meta.UpcomingRuns.Runs[0].At != start.Format(time.RFC3339) {
			t.Errorf("runs %+v, want the start date", doc.Meta.UpcomingRuns.Runs)
		}
	})

	t.Run("a stored due cursor is first and marked due", func(t *testing.T) {
		cursor := now.Add(-20 * time.Second).Truncate(time.Second)
		f.setTiming(t, f.scheduleID, map[string]any{"cron_expression": "* * * * *", "timezone": "UTC", "start_date_time": nil, "end_date_time": nil, "next_run_at": cursor})
		doc := decodeUpcoming(t, f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs?count=3", f.owner.ID))
		runs := doc.Meta.UpcomingRuns.Runs
		if len(runs) != 3 || !runs[0].Due || runs[0].At != cursor.Format(time.RFC3339) || runs[1].Due {
			t.Errorf("runs %+v, want the due cursor first", runs)
		}
	})

	t.Run("an overdue stored cursor is due once and the rest continue from now", func(t *testing.T) {
		before := time.Now().UTC()
		cursor := before.Truncate(time.Hour).Add(-5 * time.Hour)
		f.setTiming(t, f.scheduleID, map[string]any{
			"cron_expression": "0 * * * *", "timezone": "UTC",
			"start_date_time": nil, "end_date_time": nil,
			"next_run_at": cursor, "misfire_grace_seconds": 0, "status": models.ScheduleStatusEnabled,
		})
		doc := decodeUpcoming(t, f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs?count=3", f.owner.ID))
		runs := doc.Meta.UpcomingRuns.Runs
		if len(runs) != 3 || !runs[0].Due || runs[0].At != cursor.Format(time.RFC3339) || runs[1].Due || runs[2].Due {
			t.Fatalf("runs %+v, want due cursor followed by two non-due runs", runs)
		}
		second, err := time.Parse(time.RFC3339, runs[1].At)
		if err != nil {
			t.Fatalf("parsing second run %q: %v", runs[1].At, err)
		}
		if !second.After(before) {
			t.Errorf("second run %s is not after %s: missed slots were listed", second, before)
		}
	})

	t.Run("a stored zone that no longer loads reads as UTC", func(t *testing.T) {
		f.setTiming(t, f.scheduleID, map[string]any{"cron_expression": "0 6 * * *", "timezone": "Mars/Olympus_Mons", "next_run_at": nil})
		doc := decodeUpcoming(t, f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs", f.owner.ID))
		if doc.Meta.UpcomingRuns.Timezone != "UTC" || doc.Meta.UpcomingRuns.StoredTimezone != "Mars/Olympus_Mons" || len(doc.Meta.UpcomingRuns.Runs) != 5 {
			t.Errorf("got %+v", doc.Meta.UpcomingRuns)
		}
	})

	t.Run("a disabled schedule answers, and UTC has no clock changes", func(t *testing.T) {
		f.setTiming(t, f.scheduleID, map[string]any{"cron_expression": "0 6 * * *", "timezone": "UTC", "status": models.ScheduleStatusDisabled, "next_run_at": nil})
		doc := decodeUpcoming(t, f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs", f.owner.ID))
		if len(doc.Meta.UpcomingRuns.Runs) != 5 || len(doc.Meta.UpcomingRuns.ClockChanges) != 0 {
			t.Errorf("got %+v", doc.Meta.UpcomingRuns)
		}
	})

	for _, count := range []string{"0", "21", "five"} {
		rec := f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs?count="+count, f.owner.ID)
		doc := decodeUpcoming(t, rec)
		if rec.Code != http.StatusBadRequest || len(doc.Errors) != 1 || doc.Errors[0].Detail != "count must be between 1 and 20" {
			t.Errorf("count=%s: %d %s", count, rec.Code, rec.Body.String())
		}
	}
}

func TestScheduleUpcoming_MisfireGrace(t *testing.T) {
	f := setupErrorEnvelope(t)
	cursor := time.Date(2027, time.May, 1, 8, 0, 0, 0, time.UTC)

	readBoth := func(t *testing.T, pinned time.Time) (UpcomingJSON, UpcomingJSON) {
		t.Helper()
		t.Cleanup(SetUpcomingClock(func() time.Time { return pinned }))
		singleRec := f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs?count=3", f.owner.ID)
		if singleRec.Code != http.StatusOK {
			t.Fatalf("single read status %d: %s", singleRec.Code, singleRec.Body.String())
		}
		single := decodeUpcoming(t, singleRec).Meta.UpcomingRuns

		until := pinned.Add(6 * time.Hour).Format(time.RFC3339)
		listPath := "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=" + f.scheduleID + "&until=" + url.QueryEscape(until)
		listRec := f.get(t, listPath, f.owner.ID)
		if listRec.Code != http.StatusOK {
			t.Fatalf("list read status %d: %s", listRec.Code, listRec.Body.String())
		}
		var listDoc upcomingListDoc
		if err := json.Unmarshal(listRec.Body.Bytes(), &listDoc); err != nil {
			t.Fatalf("decoding list response: %v", err)
		}
		list, ok := listDoc.Meta.UpcomingRuns[f.scheduleID]
		if !ok {
			t.Fatalf("schedule %s missing from list response %+v", f.scheduleID, listDoc.Meta.UpcomingRuns)
		}
		return single, list
	}

	t.Run("enabled just inside the limit lists the cursor as due on both endpoints", func(t *testing.T) {
		f.setTiming(t, f.scheduleID, map[string]any{
			"cron_expression": "0 */2 * * *", "timezone": "UTC",
			"start_date_time": nil, "end_date_time": nil,
			"next_run_at": cursor, "misfire_grace_seconds": 3600, "status": models.ScheduleStatusEnabled,
		})
		single, list := readBoth(t, cursor.Add(time.Hour-time.Second))
		for name, got := range map[string]UpcomingJSON{"single": single, "list": list} {
			if len(got.Runs) < 2 || !got.Runs[0].Due || got.Runs[0].At != cursor.Format(time.RFC3339) || got.Runs[1].Due || got.Runs[1].At != "2027-05-01T10:00:00Z" {
				t.Errorf("%s runs %+v, want due cursor at 08:00 then 10:00", name, got.Runs)
			}
		}
	})

	t.Run("enabled just outside the limit omits the cursor on both endpoints", func(t *testing.T) {
		f.setTiming(t, f.scheduleID, map[string]any{
			"cron_expression": "0 */2 * * *", "timezone": "UTC",
			"start_date_time": nil, "end_date_time": nil,
			"next_run_at": cursor, "misfire_grace_seconds": 3600, "status": models.ScheduleStatusEnabled,
		})
		single, list := readBoth(t, cursor.Add(time.Hour+time.Second))
		for name, got := range map[string]UpcomingJSON{"single": single, "list": list} {
			if len(got.Runs) < 2 || got.Runs[0].Due || got.Runs[0].At != "2027-05-01T10:00:00Z" {
				t.Errorf("%s runs %+v, want 10:00 first without a due cursor", name, got.Runs)
			}
		}
	})

	t.Run("enabled with limit 0 keeps an overdue cursor due on both endpoints", func(t *testing.T) {
		f.setTiming(t, f.scheduleID, map[string]any{
			"cron_expression": "0 */2 * * *", "timezone": "UTC",
			"start_date_time": nil, "end_date_time": nil,
			"next_run_at": cursor, "misfire_grace_seconds": 0, "status": models.ScheduleStatusEnabled,
		})
		single, list := readBoth(t, cursor.Add(5*time.Hour))
		for name, got := range map[string]UpcomingJSON{"single": single, "list": list} {
			if len(got.Runs) < 2 || !got.Runs[0].Due || got.Runs[0].At != cursor.Format(time.RFC3339) || got.Runs[1].Due || got.Runs[1].At != "2027-05-01T14:00:00Z" {
				t.Errorf("%s runs %+v, want due cursor at 08:00 then 14:00", name, got.Runs)
			}
		}
	})

	t.Run("disabled schedule keeps its overdue cursor even outside the limit", func(t *testing.T) {
		f.setTiming(t, f.scheduleID, map[string]any{
			"cron_expression": "0 */2 * * *", "timezone": "UTC",
			"start_date_time": nil, "end_date_time": nil,
			"next_run_at": cursor, "misfire_grace_seconds": 3600, "status": models.ScheduleStatusDisabled,
		})
		single, list := readBoth(t, cursor.Add(5*time.Hour))
		for name, got := range map[string]UpcomingJSON{"single": single, "list": list} {
			if len(got.Runs) < 2 || !got.Runs[0].Due || got.Runs[0].At != cursor.Format(time.RFC3339) || got.Runs[1].Due || got.Runs[1].At != "2027-05-01T14:00:00Z" {
				t.Errorf("%s runs %+v, want due cursor at 08:00 then 14:00 for disabled preview", name, got.Runs)
			}
		}
	})
}

func TestScheduleUpcoming_ListForm(t *testing.T) {
	f := setupErrorEnvelope(t)
	now := time.Now().UTC()
	// The enabled source schedule runs every minute: more than 200 runs in a day.
	f.setTiming(t, f.enabledSourceSchedule, map[string]any{"cron_expression": "* * * * *", "next_run_at": nil})
	// The job template schedule is weekly in Brussels, so it may have no run before until.
	f.setTiming(t, f.scheduleID, map[string]any{"cron_expression": "0 9 * * 1", "timezone": "Europe/Brussels", "next_run_at": nil})

	// A schedule of the second organization, which the owner also administers: only the
	// organization in the path stands between the caller and it.
	var other models.Organization
	if err := f.db.Where("name = ?", f.otherOrg).Take(&other).Error; err != nil {
		t.Fatal(err)
	}
	foreign := models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: other.ID, Name: "upcoming-foreign-" + uuid.NewString()[:8], Type: models.ScheduleTypeWorkflow,
		Status: models.ScheduleStatusEnabled, CronExpression: "* * * * *", Timezone: "UTC",
	}
	if err := f.db.Create(&foreign).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", foreign.ID).Delete(&models.AnsibleSchedule{}) })
	ids := strings.Join([]string{f.enabledSourceSchedule, f.scheduleID, foreign.ID.String()}, ",")
	path := "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=" + ids +
		"&until=" + url.QueryEscape(now.Add(24*time.Hour).Format(time.RFC3339))
	rec := f.get(t, path, f.owner.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var doc upcomingListDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	minute, ok := doc.Meta.UpcomingRuns[f.enabledSourceSchedule]
	if !ok || len(minute.Runs) != 200 || minute.Truncated == nil || !*minute.Truncated {
		t.Errorf("every minute: %d runs, truncated %v", len(minute.Runs), minute.Truncated)
	}
	weekly, ok := doc.Meta.UpcomingRuns[f.scheduleID]
	if !ok || weekly.Truncated == nil || *weekly.Truncated || len(weekly.ClockChanges) == 0 {
		t.Errorf("weekly: %+v; want an untruncated entry with the zone's next clock change", weekly)
	}
	if _, ok := doc.Meta.UpcomingRuns[foreign.ID.String()]; ok {
		t.Errorf("another organization's schedule %s is answered", foreign.ID)
	}

	many := make([]string, 101)
	for i := range many {
		many[i] = uuid.NewString()
	}
	for name, p := range map[string]string{
		"101 ids":       "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=" + strings.Join(many, ","),
		"until 49 h":    "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=" + f.scheduleID + "&until=" + url.QueryEscape(now.Add(49*time.Hour).Format(time.RFC3339)),
		"malformed id":  "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=nope",
		"until garbage": "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=" + f.scheduleID + "&until=tomorrow",
		// The horizon holds even when no requested schedule matches.
		"until 49 h, no ids":        "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?until=" + url.QueryEscape(now.Add(49*time.Hour).Format(time.RFC3339)),
		"until 49 h, unmatched id":  "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=" + uuid.NewString() + "&until=" + url.QueryEscape(now.Add(49*time.Hour).Format(time.RFC3339)),
		"until in the past, no ids": "/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?until=" + url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339)),
	} {
		if rec := f.get(t, p, f.owner.ID); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400: %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestScheduleUpcoming_Preview(t *testing.T) {
	f := setupErrorEnvelope(t)
	base := "/organizations/" + f.orgName + "/ansible/schedules/preview?"

	// A saved schedule with no due cursor previews the same runs and clock changes S1 answers.
	f.setTiming(t, f.scheduleID, map[string]any{"cron_expression": "0 6-20/2 * * *", "timezone": "Europe/Brussels", "status": models.ScheduleStatusEnabled, "next_run_at": nil, "start_date_time": nil, "end_date_time": nil})
	saved := decodeUpcoming(t, f.get(t, "/ansible/schedules/"+f.scheduleID+"/upcoming-runs", f.owner.ID)).Meta.UpcomingRuns
	preview := decodeUpcoming(t, f.get(t, base+"cron-expression="+url.QueryEscape("0 6-20/2 * * *")+"&timezone=Europe%2FBrussels", f.owner.ID)).Meta.UpcomingRuns
	a, _ := json.Marshal(saved)
	b, _ := json.Marshal(preview)
	if string(a) != string(b) {
		t.Errorf("preview differs from the saved schedule's upcoming runs:\n saved   %s\n preview %s", a, b)
	}

	start, end := time.Now().UTC().Add(48*time.Hour).Format(time.RFC3339), time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339)
	for name, c := range map[string]struct{ query, detail string }{
		"bad expression":   {"cron-expression=nope&timezone=UTC", ""},
		"unknown zone":     {"cron-expression=" + url.QueryEscape("0 * * * *") + "&timezone=Mars%2FOlympus_Mons", ""},
		"TZ prefix":        {"cron-expression=" + url.QueryEscape("TZ=UTC 0 * * * *") + "&timezone=UTC", "invalid cron expression: a time zone prefix is not accepted; set the timezone attribute"},
		"CRON_TZ prefix":   {"cron-expression=" + url.QueryEscape("CRON_TZ=UTC 0 * * * *") + "&timezone=UTC", "invalid cron expression: a time zone prefix is not accepted; set the timezone attribute"},
		"CRON_TZ=Local":    {"cron-expression=" + url.QueryEscape("CRON_TZ=Local 0 * * * *") + "&timezone=UTC", "invalid cron expression: a time zone prefix is not accepted; set the timezone attribute"},
		"no date":          {"cron-expression=" + url.QueryEscape("0 0 30 2 *") + "&timezone=UTC", "invalid cron expression: 0 0 30 2 * matches no date"},
		"end before start": {"cron-expression=" + url.QueryEscape("0 * * * *") + "&timezone=UTC&start-date-time=" + url.QueryEscape(start) + "&end-date-time=" + url.QueryEscape(end), "end-date-time must not be before start-date-time"},
		"count 0":          {"cron-expression=" + url.QueryEscape("0 * * * *") + "&timezone=UTC&count=0", "count must be between 1 and 20"},
		"count 21":         {"cron-expression=" + url.QueryEscape("0 * * * *") + "&timezone=UTC&count=21", "count must be between 1 and 20"},
	} {
		rec := f.get(t, base+c.query, f.owner.ID)
		doc := decodeUpcoming(t, rec)
		if rec.Code != http.StatusBadRequest || len(doc.Errors) != 1 || (c.detail != "" && doc.Errors[0].Detail != c.detail) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}

	t.Run("cron expression over 100 characters", func(t *testing.T) {
		const expression = "0 6,8,10,12,14,16,18,20,22 1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31 1,2,3,4,5,6,7,8,9,10,11,12 1,2,3,4,5"
		const detail = "cron expression must be at most 100 characters"
		preview := f.get(t, base+"cron-expression="+url.QueryEscape(expression)+"&timezone=UTC", f.owner.ID)
		if preview.Code != http.StatusBadRequest || !strings.Contains(preview.Body.String(), detail) {
			t.Errorf("preview = %d (%s), want 400 with the cron maximum", preview.Code, preview.Body)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/organizations/"+f.orgName+"/ansible/schedules",
			strings.NewReader(scheduleBody(t, map[string]any{"cron-expression": expression, "job-template-id": f.scheduleTemplateID(t)})))
		req.Header.Set("X-Test-User", f.owner.ID.String())
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), detail) {
			t.Errorf("create = %d (%s), want 400 with the cron maximum", rec.Code, rec.Body)
		}
	})

	// Create answers CRON_TZ=Local with the same 400.
	req := httptest.NewRequest(http.MethodPost, "/organizations/"+f.orgName+"/ansible/schedules",
		strings.NewReader(scheduleBody(t, map[string]any{"cron-expression": "CRON_TZ=Local 0 2 * * *", "job-template-id": f.scheduleTemplateID(t)})))
	req.Header.Set("X-Test-User", f.owner.ID.String())
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "a time zone prefix is not accepted") {
		t.Errorf("create with CRON_TZ=Local: %d %s", rec.Code, rec.Body.String())
	}
}

// A user of no organization is answered every read as if the schedule or organization did not exist, and a
// member who may not read schedules is refused.
func TestScheduleUpcoming_NeedsAnsibleRead(t *testing.T) {
	f := setupErrorEnvelope(t)
	stranger := &models.User{ID: uuid.New(), ZitadelSubject: "upcoming-" + uuid.NewString()[:8], Email: uuid.NewString()[:8] + "@upcoming.test"}
	if err := f.db.Create(stranger).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", stranger.ID).Delete(&models.User{}) })
	var org models.Organization
	if err := f.db.First(&org, "name = ?", f.orgName).Error; err != nil {
		t.Fatal(err)
	}
	member := &models.User{ID: uuid.New(), ZitadelSubject: "upcoming-" + uuid.NewString()[:8], Email: uuid.NewString()[:8] + "@upcoming.test"}
	if err := f.db.Create(member).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("user_id = ?", member.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", member.ID).Delete(&models.User{})
	})
	if err := f.db.Create(&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: member.ID}).Error; err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/ansible/schedules/" + f.scheduleID + "/upcoming-runs",
		"/organizations/" + f.orgName + "/ansible/schedules/upcoming-runs?filter[schedule-id]=" + f.scheduleID,
		"/organizations/" + f.orgName + "/ansible/schedules/preview?cron-expression=" + url.QueryEscape("0 * * * *") + "&timezone=UTC",
	} {
		if rec := f.get(t, p, stranger.ID); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, rec.Code)
		}
		if rec := f.get(t, p, member.ID); rec.Code != http.StatusForbidden {
			t.Errorf("%s to a member without the permission: status %d, want 403", p, rec.Code)
		}
	}
}

// scheduleTemplateID is the job template the fixture's job_template schedule names.
func (f *errorEnvelopeFixture) scheduleTemplateID(t *testing.T) string {
	t.Helper()
	var s models.AnsibleSchedule
	if err := f.db.Where("id = ?", f.scheduleID).Take(&s).Error; err != nil || s.JobTemplateID == nil {
		t.Fatalf("reading schedule %s: %v", f.scheduleID, err)
	}
	return s.JobTemplateID.String()
}
