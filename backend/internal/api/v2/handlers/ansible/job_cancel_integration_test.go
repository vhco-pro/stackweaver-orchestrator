// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestJobCancelRefusals(t *testing.T) {
	f := setupErrorEnvelope(t)
	job := f.insertJob(t, nil, nil)
	cancel := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/ansible/jobs/"+job.ID.String()+"/actions/cancel", nil)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}
	t.Run("finished job", func(t *testing.T) {
		rec := cancel()
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), "job cannot be canceled in status: successful")
	})
	t.Run("write error", func(t *testing.T) {
		require.NoError(t, f.db.Model(&job).Update("status", models.AnsibleJobStatusRunning).Error)
		const internal = "injected error writing ansible_jobs"
		const callback = "test:cancel-write-error"
		update := f.db.Callback().Update()
		require.NoError(t, update.Before("gorm:update").Register(callback, func(tx *gorm.DB) {
			if tx.Statement.Table == "ansible_jobs" {
				_ = tx.AddError(errors.New(internal))
			}
		}))
		t.Cleanup(func() { require.NoError(t, update.Remove(callback)) })

		rec := cancel()
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), "Could not cancel job")
		require.NotContains(t, rec.Body.String(), internal)
		require.NoError(t, f.db.Take(&job, "id = ?", job.ID).Error)
		require.Equal(t, models.AnsibleJobStatusRunning, job.Status)
	})
	// failReads makes reads of jobs fail from the moment armed answers true.
	failReads := func(t *testing.T, armed func() bool) {
		t.Helper()
		const callback = "test:cancel-read-error"
		query := f.db.Callback().Query()
		require.NoError(t, query.Before("gorm:query").Register(callback, func(tx *gorm.DB) {
			if tx.Statement.Table == "ansible_jobs" && armed() {
				_ = tx.AddError(errors.New("injected error reading ansible_jobs"))
			}
		}))
		t.Cleanup(func() { require.NoError(t, query.Remove(callback)) })
	}
	t.Run("read error is not a missing job", func(t *testing.T) {
		failReads(t, func() bool { return true })
		rec := cancel()
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "injected")
	})
	t.Run("canceled job that cannot be read again", func(t *testing.T) {
		written := false
		const callback = "test:cancel-written"
		update := f.db.Callback().Update()
		require.NoError(t, update.After("gorm:update").Register(callback, func(tx *gorm.DB) {
			written = written || tx.Statement.Table == "ansible_jobs"
		}))
		t.Cleanup(func() { require.NoError(t, update.Remove(callback)) })
		failReads(t, func() bool { return written })

		rec := cancel()
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), `"status":"canceled"`)
	})
}
