// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
)

// TestPlaybookDetailColumnsMigrate (playbook detail redesign, AC-21): migrating a previous-release
// database that holds playbooks, snapshot uploads, jobs and templates adds the snapshot's commit
// subject and author, the job's source commit and the template run-history index, defaults the new
// columns to empty on existing rows, leaves every existing value as it was, and publishes the raised
// schema version.
func TestPlaybookDetailColumnsMigrate(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	template := w.template(t, db)
	upload, job := uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO playbook_snapshot_uploads (id, playbook_id, work_item_id, attempt, sequence, commit, size_bytes, sha256, created_at)
		VALUES (?, ?, 'wi-1', 1, 7, 'abc123', 2048, 'f00d', now())`, upload, w.playbook)
	mustExec(t, db, `INSERT INTO ansible_jobs (id, project_id, inventory_id, playbook_id, template_id, name, status, playbook_snapshot_upload_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'nightly', 'successful', ?, now(), now())`, job, w.project, w.inventory, w.playbook, template, upload)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the previous release's database: %v", err)
	}

	if got := scalar[string](t, db, `SELECT commit_subject || '|' || commit_author || '|' || commit || '|' || size_bytes::text FROM playbook_snapshot_uploads WHERE id = ?`, upload); got != "||abc123|2048" {
		t.Errorf("the existing upload reads %q, want empty subject and author beside its unchanged commit and size", got)
	}
	if got := scalar[string](t, db, `SELECT source_commit || '|' || name || '|' || status || '|' || playbook_snapshot_upload_id::text FROM ansible_jobs WHERE id = ?`, job); got != "|nightly|successful|"+upload.String() {
		t.Errorf("the existing job reads %q, want an empty source commit beside its unchanged values", got)
	}
	for _, column := range []string{"playbook_snapshot_uploads.commit_subject", "playbook_snapshot_uploads.commit_author", "ansible_jobs.source_commit"} {
		if got := scalar[string](t, db, `SELECT is_nullable || '|' || coalesce(column_default, '') FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name || '.' || column_name = ?`, column); got != "NO|''::character varying" {
			t.Errorf("%s is %q, want not null with an empty default", column, got)
		}
	}
	if got := scalar[string](t, db, `SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_ansible_jobs_template_created'`); got != "CREATE INDEX idx_ansible_jobs_template_created ON public.ansible_jobs USING btree (template_id, created_at DESC)" {
		t.Errorf("the template run-history index is %q", got)
	}
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != baseVersion {
		t.Errorf("the recorded schema version is %d, want %d", got, baseVersion)
	}
}
