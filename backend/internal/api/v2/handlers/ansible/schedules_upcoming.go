// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// The upcoming-runs reads (the Schedules spec, S1) and the preview of unsaved timing (S3). Each
// answers a value with no identity of its own, so it is written with jsonapi.WriteMeta. Every
// instant is UTC; a client renders local times from the instant and the offset.

const (
	defaultUpcomingCount = 5
	// maxUpcomingIDs is the most schedules the list form answers in one request.
	maxUpcomingIDs = 100
	// defaultUpcomingUntil is how far ahead the list form reads when no until is given.
	defaultUpcomingUntil = 24 * time.Hour
)

// upcomingNow is the clock the upcoming-runs reads and the preview count from. Production reads the
// wall clock. The golden response recorder pins it (SetUpcomingClock), because which clock
// changes these routes answer depends on now.
var upcomingNow = time.Now

// SetUpcomingClock pins the clock of the upcoming-runs reads and the preview, and returns the
// function that restores the wall clock. Only the golden response recorder calls it, before it
// serves any request.
func SetUpcomingClock(now func() time.Time) (restore func()) {
	prev := upcomingNow
	upcomingNow = now
	return func() { upcomingNow = prev }
}

// UpcomingRunJSON is one upcoming run. Adjustment is null for an ordinary run; Slot, the wall time
// the expression named, is present only with an adjustment.
type UpcomingRunJSON struct {
	At               string  `json:"at"`
	UTCOffsetSeconds int     `json:"utc-offset-seconds"`
	ZoneAbbreviation string  `json:"zone-abbreviation"`
	Adjustment       *string `json:"adjustment"`
	Slot             *string `json:"slot,omitempty"`
	Due              bool    `json:"due,omitempty"`
}

// ClockChangeJSON is one transition of the schedule's zone.
type ClockChangeJSON struct {
	At                  string `json:"at"`
	OffsetBeforeSeconds int    `json:"offset-before-seconds"`
	OffsetAfterSeconds  int    `json:"offset-after-seconds"`
	AbbreviationBefore  string `json:"abbreviation-before"`
	AbbreviationAfter   string `json:"abbreviation-after"`
	LocalFrom           string `json:"local-from"`
	LocalTo             string `json:"local-to"`
	Kind                string `json:"kind"`
}

// UpcomingJSON is a schedule's upcoming runs. Truncated is present only in the list form.
type UpcomingJSON struct {
	Timezone       string            `json:"timezone"`
	StoredTimezone string            `json:"stored-timezone,omitempty"`
	Rule           string            `json:"rule"`
	Runs           []UpcomingRunJSON `json:"runs"`
	ClockChanges   []ClockChangeJSON `json:"clock-changes"`
	Truncated      *bool             `json:"truncated,omitempty"`
}

// upcomingMeta is the document's meta: one schedule's runs, or a map of them by schedule id.
type upcomingMeta[T any] struct {
	UpcomingRuns T `json:"upcoming-runs"`
}

func formatUpcoming(u ansible.Upcoming, list bool) UpcomingJSON {
	out := UpcomingJSON{
		Timezone: u.Timezone, StoredTimezone: u.StoredTimezone, Rule: u.Rule,
		Runs: make([]UpcomingRunJSON, 0, len(u.Runs)), ClockChanges: make([]ClockChangeJSON, 0, len(u.ClockChanges)),
	}
	for _, r := range u.Runs {
		run := UpcomingRunJSON{
			At: jsonapi.FormatTime(r.At), UTCOffsetSeconds: r.UTCOffsetSeconds, ZoneAbbreviation: r.ZoneAbbreviation, Due: r.Due,
		}
		if r.Adjustment != "" {
			adjustment, slot := r.Adjustment, r.Slot.Format("15:04")
			run.Adjustment, run.Slot = &adjustment, &slot
		}
		out.Runs = append(out.Runs, run)
	}
	for _, c := range u.ClockChanges {
		out.ClockChanges = append(out.ClockChanges, ClockChangeJSON{
			At: jsonapi.FormatTime(c.At), OffsetBeforeSeconds: c.OffsetBeforeSeconds, OffsetAfterSeconds: c.OffsetAfterSeconds,
			AbbreviationBefore: c.AbbreviationBefore, AbbreviationAfter: c.AbbreviationAfter,
			LocalFrom: c.LocalFrom, LocalTo: c.LocalTo, Kind: c.Kind,
		})
	}
	if list {
		truncated := u.Truncated
		out.Truncated = &truncated
	}
	return out
}

// upcomingCount reads ?count: absent is the default, anything that is not a number reads as 0,
// which UpcomingRuns refuses with its own message.
func upcomingCount(c *gin.Context) int {
	raw, ok := c.GetQuery("count")
	if !ok {
		return defaultUpcomingCount
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0
	}
	return n
}

// writeUpcomingError answers a caller-input error with 400 and its sentence, anything else 500.
func writeUpcomingError(c *gin.Context, err error) {
	if errors.Is(err, ansible.ErrInvalidInput) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	apierror.Internal(c, "Failed to compute the upcoming runs", err)
}

// storedUpcomingInput is the UpcomingInput for a saved schedule: its timing read as the
// scheduler reads it, with its cursor. Enabled schedules apply their misfire grace so an
// occurrence the next tick will skip is not listed as due; disabled schedules keep their stored
// preview.
func storedUpcomingInput(s *models.AnsibleSchedule, now time.Time) ansible.UpcomingInput {
	in := ansible.UpcomingInput{
		CronExpression: s.CronExpression, Timezone: s.Timezone,
		StartDateTime: s.StartDateTime, EndDateTime: s.EndDateTime,
		From: now, Stored: true, Cursor: s.NextRunAt,
	}
	if s.Status == models.ScheduleStatusEnabled {
		in.MisfireGrace = s.MisfireGrace()
	}
	return in
}

// UpcomingRuns answers GET /api/v2/ansible/schedules/:schedule_id/upcoming-runs?count=5: the next
// runs of a saved schedule, whatever its status, so a disabled schedule shows when it would run.
func (h *ScheduleHandler) UpcomingRuns(c *gin.Context) {
	id, err := uuid.Parse(c.Param("schedule_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid schedule ID")
		return
	}
	schedule, err := h.schedulerService.GetSchedule(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}
	if !h.canReadOrg(c, schedule.OrganizationID, "You do not have permission to view this schedule", "Schedule not found") {
		return
	}
	in := storedUpcomingInput(schedule, upcomingNow())
	in.Count = upcomingCount(c)
	upcoming, err := h.schedulerService.UpcomingRuns(in)
	if err != nil {
		writeUpcomingError(c, err)
		return
	}
	jsonapi.WriteMeta(c, http.StatusOK, upcomingMeta[UpcomingJSON]{UpcomingRuns: formatUpcoming(upcoming, false)})
}

// ListUpcomingRuns answers GET /api/v2/organizations/:name/ansible/schedules/upcoming-runs with
// filter[schedule-id]=<id>,<id> (at most 100) and until (RFC 3339, at most 48 hours ahead, default
// 24 hours): each requested schedule's runs up to until. An id outside the organization is
// answered as absent.
func (h *ScheduleHandler) ListUpcomingRuns(c *gin.Context) {
	org, ok := h.readableOrg(c, "You do not have permission to list schedules in this organization")
	if !ok {
		return
	}
	var ids []uuid.UUID
	if raw := strings.TrimSpace(c.Query("filter[schedule-id]")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			id, err := uuid.Parse(strings.TrimSpace(part))
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "filter[schedule-id] must be a comma-separated list of schedule IDs")
				return
			}
			ids = append(ids, id)
		}
	}
	if len(ids) > maxUpcomingIDs {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "filter[schedule-id] names more than 100 schedules")
		return
	}
	now := upcomingNow()
	until := now.Add(defaultUpcomingUntil)
	if raw := c.Query("until"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "until must be an RFC 3339 time")
			return
		}
		until = parsed
	}
	// The horizon is checked here as well as in UpcomingRuns, so it holds when no requested
	// schedule matches and the loop below never runs.
	if until.Before(now) || until.Sub(now) > ansible.UpcomingListHorizon {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "until must be within 48 hours from now")
		return
	}
	schedules, err := h.schedulerService.ListSchedulesByIDs(org.ID, ids)
	if err != nil {
		apierror.Internal(c, "Failed to list schedules", err)
		return
	}
	out := make(map[string]UpcomingJSON, len(schedules))
	for i := range schedules {
		in := storedUpcomingInput(&schedules[i], now)
		in.Until = &until
		upcoming, err := h.schedulerService.UpcomingRuns(in)
		if err != nil {
			writeUpcomingError(c, err)
			return
		}
		out[schedules[i].ID.String()] = formatUpcoming(upcoming, true)
	}
	jsonapi.WriteMeta(c, http.StatusOK, upcomingMeta[map[string]UpcomingJSON]{UpcomingRuns: out})
}

// Preview answers GET /api/v2/organizations/:name/ansible/schedules/preview with cron-expression,
// timezone, start-date-time, end-date-time and count: the runs unsaved timing would make, or 400
// with the create's message. It reads and writes no schedule.
func (h *ScheduleHandler) Preview(c *gin.Context) {
	if _, ok := h.readableOrg(c, "You do not have permission to list schedules in this organization"); !ok {
		return
	}
	in := ansible.UpcomingInput{
		CronExpression: c.Query("cron-expression"), Timezone: c.Query("timezone"),
		From: upcomingNow(), Count: upcomingCount(c),
	}
	// The names stay literal at each c.Query call, where the golden harness records what a handler
	// reads for the API reference.
	var ok bool
	if in.StartDateTime, ok = optionalPreviewTime(c, "start-date-time", c.Query("start-date-time")); !ok {
		return
	}
	if in.EndDateTime, ok = optionalPreviewTime(c, "end-date-time", c.Query("end-date-time")); !ok {
		return
	}
	upcoming, err := h.schedulerService.UpcomingRuns(in)
	if err != nil {
		writeUpcomingError(c, err)
		return
	}
	jsonapi.WriteMeta(c, http.StatusOK, upcomingMeta[UpcomingJSON]{UpcomingRuns: formatUpcoming(upcoming, false)})
}

// optionalPreviewTime reads an optional RFC 3339 query value, answering 400 itself when it does
// not parse.
func optionalPreviewTime(c *gin.Context, name, raw string) (*time.Time, bool) {
	if raw == "" {
		return nil, true
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", name+" must be an RFC 3339 time")
		return nil, false
	}
	return &parsed, true
}

// readableOrg resolves :name and checks Ansible read on it, answering 404 or 403 itself.
func (h *ScheduleHandler) readableOrg(c *gin.Context, forbidden string) (*models.Organization, bool) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil, false
	}
	if !h.canReadOrg(c, org.ID, forbidden, "Organization not found") {
		return nil, false
	}
	return org, true
}

// canReadOrg checks CheckOrgReadAnsible for the caller, the check the schedule reads apply,
// answering 401, 403 or 500 itself, and 404 with missing to a caller outside the organization.
func (h *ScheduleHandler) canReadOrg(c *gin.Context, orgID uuid.UUID, forbidden, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	ok, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, orgID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !ok {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, forbidden, missing)
		return false
	}
	return true
}
