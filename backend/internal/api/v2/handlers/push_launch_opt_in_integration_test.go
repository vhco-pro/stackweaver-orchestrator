// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// A template whose launch on push is turned off while a delivery launches it gets no job, whether that
// comes before its launch reads it or makes the launch start again (#725).
func TestPushLaunch_OptInTurnedOffDuringTheDelivery(t *testing.T) {
	for name, launching := range map[string]bool{"before the launch": false, "between two attempts": true} {
		t.Run(name, func(t *testing.T) {
			f := setupWaitingRun(t)
			_, push := f.pushedRun(t, models.VCSProviderGitHub)
			other := f.secondTemplate(t)
			f.publish(t, "s0")

			// The delivery lists the templates without their relations, and a launch reads one with them.
			hook, turnedOff := "test:opt-out-"+uuid.NewString()[:8], false
			if err := f.db.Callback().Query().After("gorm:after_query").Register(hook, func(tx *gorm.DB) {
				if turnedOff || tx.Statement.Table != "ansible_job_templates" || len(tx.Statement.Preloads) > 0 != launching {
					return
				}
				if launching && tx.Statement.ReflectValue.FieldByName("ID").Interface() != f.tmpl.ID {
					return
				}
				turnedOff = true
				if err := tx.Session(&gorm.Session{NewDB: true, Context: context.Background()}).Model(&models.AnsibleJobTemplate{}).
					Where("id = ?", f.tmpl.ID).Update("launch_on_webhook", false).Error; err != nil {
					t.Errorf("turning launch on push off: %v", err)
				}
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Callback().Query().Remove(hook); err != nil {
					t.Error(err)
				}
			})
			push()
			if !turnedOff {
				t.Fatal("the delivery read no template")
			}
			var jobs int64
			if err := f.db.Model(&models.AnsibleJob{}).Where("template_id = ?", f.tmpl.ID).Count(&jobs).Error; err != nil {
				t.Fatal(err)
			}
			if jobs != 0 {
				t.Errorf("the push launched %d jobs of a template that was opted out", jobs)
			}
			f.launchedBy(t, other.ID)
		})
	}
}
