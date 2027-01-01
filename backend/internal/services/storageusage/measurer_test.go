// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package storageusage

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestMeasurer_StartMeasuresImmediatelyAndOnInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		passes := 0
		measurer := NewMeasurer(func() (*gorm.DB, error) {
			passes++
			return nil, context.DeadlineExceeded
		}, nil, time.Hour)

		measurer.Start(ctx)
		synctest.Wait()
		if passes != 1 {
			t.Fatalf("passes at startup = %d, want 1", passes)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if passes != 2 {
			t.Fatalf("passes after one interval = %d, want 2", passes)
		}
	})
}

func TestMeasurer_ReportsFailuresAndAge(t *testing.T) {
	reporter := &recordingReporter{}
	measurer := &Measurer{reporter: reporter}
	org := uuid.New()
	databaseErr := errors.New("test database error")
	measurer.reportMeasurementError(org, &repository.StorageMeasureError{Kind: "state", Err: databaseErr})
	measurer.reportMeasurementError(org, databaseErr)

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	oldest := now.Add(-3 * time.Hour)
	measurer.reportOldestSnapshot(now, &oldest)
	measurer.reportOldestSnapshot(now, nil)
	if want := []string{"state", "snapshot"}; !slices.Equal(reporter.kinds, want) {
		t.Errorf("failure kinds = %v, want %v", reporter.kinds, want)
	}
	if want := []time.Duration{3 * time.Hour, 0}; !slices.Equal(reporter.ages, want) {
		t.Errorf("snapshot ages = %v, want %v", reporter.ages, want)
	}
}

type recordingReporter struct {
	kinds []string
	ages  []time.Duration
}

func (r *recordingReporter) MeasureFailed(kind string) {
	r.kinds = append(r.kinds, kind)
}

func (r *recordingReporter) OldestSnapshot(age time.Duration) {
	r.ages = append(r.ages, age)
}
