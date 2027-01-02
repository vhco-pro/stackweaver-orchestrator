// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A branch can go back to a commit that already ran, and a delivery of that commit can also be an old
// one sent again. The branch's head tells them apart: the first runs, the second does not.

//go:build integration

package handlers

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

const zeroCommit = "0000000000000000000000000000000000000000"

// rewindCase delivers pushes to one provider's workspace.
type rewindCase struct {
	name string
	ws   *models.Workspace
	// push delivers a push that adds commit; back one that moves the branch back to it.
	push, back func(t *testing.T, commit string)
	remove     func(t *testing.T)
}

func (f *captureFixture) rewindCases() []rewindCase {
	githubBack := func(commit string) map[string]any {
		body := f.githubPush(commit)
		body["forced"], body["commits"] = true, []map[string]any{}
		return body
	}
	adoBack := func(commit string) map[string]any {
		body := f.adoPush(commit)
		delete(body["resource"].(map[string]any), "commits")
		return body
	}
	return []rewindCase{
		{
			"GitHub", f.wsApp,
			func(t *testing.T, commit string) { f.github(t, "push", f.githubPush(commit)) },
			func(t *testing.T, commit string) { f.github(t, "push", githubBack(commit)) },
			func(t *testing.T) {
				body := githubBack(zeroCommit)
				body["deleted"] = true
				f.github(t, "push", body)
			},
		},
		{
			"Azure DevOps", f.wsADO,
			func(t *testing.T, commit string) { f.azure(t, f.adoPush(commit)) },
			func(t *testing.T, commit string) { f.azure(t, adoBack(commit)) },
			func(t *testing.T) { f.azure(t, adoBack(zeroCommit)) },
		},
	}
}

func (f *captureFixture) finishRuns(t *testing.T, ws *models.Workspace) {
	t.Helper()
	if err := f.db.Model(&models.Run{}).Where("workspace_id = ?", ws.ID).Update("status", models.RunStatusApplied).Error; err != nil {
		t.Fatal(err)
	}
}

// runsAt lists the workspace's runs, oldest first, by the start of their commit and their status.
func (f *captureFixture) runsAt(t *testing.T, ws *models.Workspace) string {
	t.Helper()
	var out []string
	for _, p := range f.pairs(t, ws) {
		out = append(out, p.cv.CommitHash[:4]+" "+string(p.run.Status))
	}
	return strings.Join(out, ", ")
}

func TestRewoundPush_RunsTheCommitTheBranchWentBackTo(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			// With file triggers on, a push that lists no file must still reach the workspace.
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", tt.ws.ID).
				Updates(map[string]any{"file_triggers_enabled": true}).Error; err != nil {
				t.Fatal(err)
			}
			head := captureHead
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return head, nil }
			tt.push(t, captureHead)
			f.finishRuns(t, tt.ws)
			head = captureNext
			tt.push(t, captureNext)
			f.finishRuns(t, tt.ws)
			head = captureHead
			tt.back(t, captureHead)
			if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, abcd pending"; got != want {
				t.Fatalf("runs = %q, want %q", got, want)
			}
			tt.back(t, captureHead)
			f.finishRuns(t, tt.ws)
			tt.back(t, captureHead)
			if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, abcd applied"; got != want {
				t.Errorf("runs after the same delivery again = %q, want %q", got, want)
			}
		})
	}
}

// manualRun starts a run by hand on ws, whose snapshot records commit.
func (f *captureFixture) manualRun(t *testing.T, ws *models.Workspace, commit string) {
	t.Helper()
	cv := &models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs"}
	manual := &models.Run{
		WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
		AutoApplyAfterPlan: true, Source: models.RunSourceAPI,
	}
	if err := f.handler.runRepo.CreateWithVersionContext(t.Context(), cv, manual); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(cv).Updates(map[string]any{"commit_hash": commit, "status": models.ConfigurationVersionStatusUploaded}).Error; err != nil {
		t.Fatal(err)
	}
}

// Somebody starts a run by hand at A after the branch went back to it, and its snapshot records A before
// the webhook is handled. That run is not the push's: the push still queues its own, with auto-apply.
func TestRewoundPush_RunsBesideAManualRunOfTheCommit(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			head := captureNext
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return head, nil }
			tt.push(t, captureHead)
			f.finishRuns(t, tt.ws)
			tt.push(t, captureNext)
			f.finishRuns(t, tt.ws)
			head = captureHead
			f.manualRun(t, tt.ws, captureHead)
			f.finishRuns(t, tt.ws)
			for range 2 { // the second delivery is a repeated one
				tt.back(t, captureHead)
				if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, abcd applied, abcd pending"; got != want {
					t.Fatalf("runs = %q, want %q", got, want)
				}
			}
		})
	}
}

// The only run at A was started by hand. A push that moves the branch back to A queues its own run, once.
func TestRewoundPush_RunsACommitThatOnlyRanByHand(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			f.manualRun(t, tt.ws, captureHead)
			f.finishRuns(t, tt.ws)
			head := captureNext
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return head, nil }
			tt.push(t, captureNext)
			f.finishRuns(t, tt.ws)
			head = captureHead
			for range 2 { // the second delivery is a repeated one
				tt.back(t, captureHead)
				if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, abcd pending"; got != want {
					t.Fatalf("runs = %q, want %q", got, want)
				}
			}
		})
	}
}

// Pushes A and B each queue a run. Replaying A creates no run and leaves both intact.
func TestRewoundPush_ARepeatedOldDeliveryRunsNothing(t *testing.T) {
	f := setupCapture(t)
	f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return captureNext, nil }
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			tt.push(t, captureHead)
			tt.push(t, captureNext)
			tt.push(t, captureHead)
			if got, want := f.runsAt(t, tt.ws), "abcd pending, 0123 pending"; got != want {
				t.Errorf("runs = %q, want %q", got, want)
			}
		})
	}
}

// Without the branch's head nobody knows which of the two it is: nothing runs, and the event says so.
func TestRewoundPush_AnUnknownHeadIsReported(t *testing.T) {
	f := setupCapture(t)
	f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return "", errors.New("no answer") }
	tt := f.rewindCases()[0]
	tt.push(t, captureHead)
	f.finishRuns(t, tt.ws)
	tt.push(t, captureNext)
	f.finishRuns(t, tt.ws)
	f.db.Where("repository = ?", f.repo).Delete(&models.WebhookEvent{})
	tt.back(t, captureHead)
	if got := len(f.pairs(t, tt.ws)); got != 2 {
		t.Errorf("%d runs, want 2", got)
	}
	events := eventsFor(t, f.installationWebhookFixture, f.repo)
	if len(events) != 1 || events[0].Status != "failed" || !strings.Contains(events[0].Message, tt.ws.Name) {
		t.Errorf("%d events, want one, failed and naming the workspace", len(events))
	}
}

func TestDeletedBranch_CancelsAndRunsNothing(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			f.db.Where("repository = ?", tt.ws.VCSRepository).Delete(&models.WebhookEvent{})
			tt.push(t, captureHead)
			tt.remove(t)
			if got, want := f.runsAt(t, tt.ws), "abcd pending"; got != want {
				t.Errorf("runs after the branch was deleted = %q, want %q", got, want)
			}
			events := eventsFor(t, f.installationWebhookFixture, tt.ws.VCSRepository)
			if len(events) != 2 || events[1].Status != "ignored" {
				t.Errorf("%d events, want two, the deletion recorded as ignored", len(events))
			}
		})
	}
}

// One Azure DevOps push can delete the workspaces' branch and update another. The deletion starts and
// cancels nothing, also when it is not the whole push.
func TestDeletedBranch_BesideAnUpdatedOne(t *testing.T) {
	f := setupCapture(t)
	f.azure(t, f.adoPush(captureHead))
	body := f.adoPush(captureHead)
	body["resource"].(map[string]any)["refUpdates"] = []map[string]any{
		{"name": "refs/heads/main", "newObjectId": zeroCommit},
		{"name": "refs/heads/other", "newObjectId": captureNext},
	}
	f.azure(t, body)
	if got, want := f.runsAt(t, f.wsADO), "abcd pending"; got != want {
		t.Errorf("runs = %q, want %q", got, want)
	}
}

// The head comes from GitHub, read with the workspace's own connection.
func TestRewoundPush_ReadsTheHeadThroughTheConnection(t *testing.T) {
	f := setupCapture(t)
	tt := f.rewindCases()[0]
	for _, c := range []struct{ head, want string }{
		{captureHead, "abcd applied, 0123 applied, abcd pending"},
		{captureNext, "abcd applied, 0123 applied"},
	} {
		f.reset(t)
		f.branchSHA = c.head
		tt.push(t, captureHead)
		f.finishRuns(t, tt.ws)
		tt.push(t, captureNext)
		f.finishRuns(t, tt.ws)
		tt.back(t, captureHead)
		if got := f.runsAt(t, tt.ws); got != c.want {
			t.Errorf("with the branch at %s: runs = %q, want %q", c.head[:4], got, c.want)
		}
	}
}

// capture queues a push of commit as another API replica would.
func (f *captureFixture) capture(t *testing.T, ws *models.Workspace, commit string) {
	t.Helper()
	other := *f.handler
	other.pushDecided = nil
	other.branchHead = func(context.Context, *models.Workspace) (string, error) { return commit, nil }
	_, created, err := other.queueCapturedRun(t.Context(), ws, captureSpec{commit: commit}, nil)
	if err != nil || !created {
		t.Fatalf("capturing %s: created %t, %v", commit[:4], created, err)
	}
}

const captureThird = "7777777777777777777777777777777777777777"

// Push C is captured while push A waits for the provider's answer, which says A.
func TestRewoundPush_OvertakenWhileTheHeadIsRead(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return captureNext, nil }
			tt.push(t, captureHead)
			f.finishRuns(t, tt.ws)
			tt.push(t, captureNext)
			f.finishRuns(t, tt.ws)
			asked := 0
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) {
				if asked++; asked > 1 {
					return captureThird, nil
				}
				f.capture(t, tt.ws, captureThird)
				return captureHead, nil
			}
			tt.back(t, captureHead)
			if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, 7777 pending"; got != want {
				t.Errorf("runs = %q, want %q", got, want)
			}
			if asked != 2 {
				t.Errorf("the provider was asked %d time(s), want again after the other push", asked)
			}
		})
	}
}

// The replica that captured B has a clock an hour ahead. C, captured while the rewind waits for the
// provider, is the newest push all the same.
func TestRewoundPush_OvertakenDespiteAnotherClock(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return captureNext, nil }
			tt.push(t, captureHead)
			f.finishRuns(t, tt.ws)
			tt.push(t, captureNext)
			f.finishRuns(t, tt.ws)
			if err := f.db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ? AND commit_hash = ?", tt.ws.ID, captureNext).
				Update("created_at", time.Now().Add(time.Hour)).Error; err != nil {
				t.Fatal(err)
			}
			asked := 0
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) {
				if asked++; asked > 1 {
					return captureThird, nil
				}
				f.capture(t, tt.ws, captureThird)
				return captureHead, nil
			}
			tt.back(t, captureHead)
			if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, 7777 pending"; got != want {
				t.Errorf("runs = %q, want %q", got, want)
			}
		})
	}
}

// The capture of a rewound push errors just as the push is delivered again.
func TestRewoundPush_ACaptureThatErrorsMeanwhileIsRetried(t *testing.T) {
	f := setupCapture(t)
	head := captureNext
	f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return head, nil }
	tt := f.rewindCases()[0]
	tt.push(t, captureHead)
	f.finishRuns(t, tt.ws)
	tt.push(t, captureNext)
	f.finishRuns(t, tt.ws)
	head = captureHead
	tt.back(t, captureHead)
	last := f.pairs(t, tt.ws)[2]
	var once sync.Once
	f.handler.pushDecided = func() {
		once.Do(func() {
			f.db.Model(&models.ConfigurationVersion{}).Where("id = ?", last.cv.ID).Update("status", models.ConfigurationVersionStatusErrored)
			f.db.Model(&models.Run{}).Where("id = ?", last.run.ID).Update("status", models.RunStatusErrored)
		})
	}
	tt.back(t, captureHead)
	if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, abcd errored, abcd pending"; got != want {
		t.Errorf("runs = %q, want %q", got, want)
	}
}

// The same when nothing called for the provider: A is the newest push, its run was canceled, and C is
// captured before the repeated delivery of A takes the lock.
func TestRewoundPush_OvertakenBeforeTheLock(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return captureThird, nil }
			tt.push(t, captureHead)
			if err := f.db.Model(&models.Run{}).Where("workspace_id = ?", tt.ws.ID).Update("status", models.RunStatusCancelled).Error; err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			f.handler.pushDecided = func() { once.Do(func() { f.capture(t, tt.ws, captureThird) }) }
			defer func() { f.handler.pushDecided = nil }()
			tt.push(t, captureHead)
			if got, want := f.runsAt(t, tt.ws), "abcd canceled, 7777 pending"; got != want {
				t.Errorf("runs = %q, want %q", got, want)
			}
		})
	}
}

// A push overtaken every time gives up and says so.
func TestRewoundPush_OvertakenEveryTimeFails(t *testing.T) {
	f := setupCapture(t)
	n := 0
	f.handler.pushDecided = func() {
		n++
		f.capture(t, f.wsApp, strings.Repeat(strconv.Itoa(n), 40))
	}
	f.github(t, "push", f.githubPush(captureHead))
	if n != maxPushAttempts {
		t.Errorf("%d attempts, want %d", n, maxPushAttempts)
	}
	if got := f.runsAt(t, f.wsApp); strings.Contains(got, "abcd") {
		t.Errorf("runs = %q, want none of the push that gave up", got)
	}
	if events := eventsFor(t, f.installationWebhookFixture, f.repo); len(events) != 1 || events[0].Status != "failed" {
		t.Errorf("%d events, want one failed", len(events))
	}
}

// One rewind delivered twice at once runs once.
func TestRewoundPush_TwoDeliveriesAtOnceRunOnce(t *testing.T) {
	f := setupCapture(t)
	head := captureNext
	f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return head, nil }
	tt := f.rewindCases()[0]
	tt.push(t, captureHead)
	f.finishRuns(t, tt.ws)
	tt.push(t, captureNext)
	f.finishRuns(t, tt.ws)
	head = captureHead
	// Both have decided before either takes the lock.
	both := make(chan struct{})
	var decided atomic.Int32
	f.handler.pushDecided = func() {
		if decided.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-time.After(10 * time.Second):
			t.Error("the other delivery never decided")
		}
	}
	var done sync.WaitGroup
	for range 2 {
		done.Go(func() { tt.back(t, captureHead) })
	}
	done.Wait()
	// The one that loses decides again, and finds the commit running.
	if n := decided.Load(); n != 3 {
		t.Errorf("%d decisions, want 3", n)
	}
	if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, abcd pending"; got != want {
		t.Errorf("runs = %q, want %q", got, want)
	}
}

// A GitHub push without a usable file list reaches workspaces its files would not. A delayed one must
// not run there, also at a commit the workspace never captured; a current one does.
func TestRewoundPush_WithoutAFileListRunsOnlyAtTheHead(t *testing.T) {
	f := setupCapture(t)
	a, _ := f.pathWorkspaces(t)
	forced := func() map[string]any { // lists a file outside a
		body := f.githubPush(captureHead)
		body["forced"] = true
		return body
	}
	empty := func() map[string]any {
		body := f.githubPush(captureHead)
		body["commits"] = []map[string]any{}
		return body
	}
	for name, push := range map[string]func() map[string]any{"forced, with files": forced, "no commits": empty} {
		for _, current := range []bool{true, false} {
			t.Run(name+", current "+strconv.FormatBool(current), func(t *testing.T) {
				f.db.Where("workspace_id = ?", a.ID).Delete(&models.Run{})
				f.db.Where("workspace_id = ?", a.ID).Delete(&models.ConfigurationVersion{})
				f.db.Where("repository = ?", f.repo).Delete(&models.WebhookEvent{})
				f.capture(t, a, captureNext)
				head, want := captureNext, "0123 pending"
				if current {
					head, want = captureHead, "0123 pending, abcd pending"
				}
				f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return head, nil }
				f.github(t, "push", push())
				if got := f.runsAt(t, a); got != want {
					t.Errorf("runs = %q, want %q", got, want)
				}
				if current {
					return
				}
				events := eventsFor(t, f.installationWebhookFixture, f.repo)
				if len(events) != 1 || events[0].Status != "ignored" || !strings.Contains(events[0].Message, "the branch is at another commit") || !strings.Contains(events[0].Message, a.Name) {
					t.Errorf("%d events, want one that names %s as not run because its branch moved on", len(events), a.Name)
				}
			})
		}
	}
}

// GitHub lists at most 2048 commits of a push, so a push that lists that many may have changed any file.
func TestPush_AFullCommitListReachesEveryWorkspace(t *testing.T) {
	f := setupCapture(t)
	a, _ := f.pathWorkspaces(t)
	push := func(before, commit string, commits int) {
		body := f.githubPush(commit)
		body["before"] = before
		listed := make([]map[string]any, commits)
		for i := range listed {
			listed[i] = map[string]any{"id": commit, "modified": []string{"README.md"}}
		}
		body["commits"] = listed
		f.github(t, "push", body)
	}
	push("", captureNext, 2047)
	if got := f.runsAt(t, a); got != "" {
		t.Errorf("runs after a push that lists every commit = %q, want none", got)
	}
	f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return captureHead, nil }
	push(captureNext, captureHead, 2048)
	if got := f.runsAt(t, a); got != "abcd pending" {
		t.Errorf("runs after a push that lists 2048 commits = %q, want one", got)
	}
}

// When the capture of a rewound push errors, delivering it again tries again.
func TestRewoundPush_AFailedCaptureCanBeRetried(t *testing.T) {
	f := setupCapture(t)
	head := captureNext
	f.handler.branchHead = func(context.Context, *models.Workspace) (string, error) { return head, nil }
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			head = captureNext
			tt.push(t, captureHead)
			f.finishRuns(t, tt.ws)
			tt.push(t, captureNext)
			f.finishRuns(t, tt.ws)
			head = captureHead
			tt.back(t, captureHead)
			last := f.pairs(t, tt.ws)[2]
			f.db.Model(&models.ConfigurationVersion{}).Where("id = ?", last.cv.ID).Update("status", models.ConfigurationVersionStatusErrored)
			f.db.Model(&models.Run{}).Where("id = ?", last.run.ID).Update("status", models.RunStatusErrored)
			tt.back(t, captureHead)
			if got, want := f.runsAt(t, tt.ws), "abcd applied, 0123 applied, abcd errored, abcd pending"; got != want {
				t.Errorf("runs = %q, want %q", got, want)
			}
		})
	}
}

func TestPush_KeepsExistingRuns(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range f.rewindCases() {
		t.Run(tt.name, func(t *testing.T) {
			tt.push(t, captureHead)
			tt.push(t, captureNext)
			if got, want := f.runsAt(t, tt.ws), "abcd pending, 0123 pending"; got != want {
				t.Errorf("runs = %q, want %q", got, want)
			}
		})
	}
}

func TestPush_SpeculativeSupersessionStaysWithinThePullRequest(t *testing.T) {
	f := setupCapture(t)
	f.setSpeculativePolicy(t, true)
	f.github(t, "push", f.githubPush(captureHead))
	deliver := func(number int, head string) {
		t.Helper()
		body := f.githubPullRequest(head)
		body["number"] = number
		f.github(t, "pull_request", body)
	}
	deliver(7, captureHead)
	deliver(8, captureHead)
	deliver(7, captureNext)
	pairs := f.pairs(t, f.wsApp)
	if len(pairs) != 4 {
		t.Fatalf("run count = %d, want four", len(pairs))
	}
	for i, want := range []models.RunStatus{
		models.RunStatusPending, models.RunStatusCancelled, models.RunStatusPending, models.RunStatusPending,
	} {
		if got := pairs[i].run.Status; got != want {
			t.Errorf("run %s of PR %d = %s, want %s", pairs[i].run.ID, pairs[i].cv.PRNumber, got, want)
		}
	}
}
