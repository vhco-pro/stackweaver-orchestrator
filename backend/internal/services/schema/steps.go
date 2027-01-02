// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	statesvc "github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
)

// migrateModels also backfills execution attempts and inventory membership provenance for version 40.
// An interrupted upgrade can run the backfills again before publishing the version.
func (m *migration) migrateModels(db *gorm.DB) error {
	if err := models.AutoMigrate(db); err != nil {
		return err
	}
	if m.publishedVersion >= 40 {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := backfillExecutionAttempts(tx); err != nil {
			return err
		}
		return backfillInventoryMemberships(tx)
	})
}

func backfillInventoryMemberships(db *gorm.DB) error {
	// Legacy links have no provenance. A VCS file owns its unowned rows and forbids hand edits to
	// membership. Elsewhere, a link with a manually owned endpoint is kept as a hand edit.
	if err := db.Exec(`UPDATE ansible_inventory_host_groups m SET reported_by = ARRAY[]::uuid[]
		FROM ansible_inventory_hosts h
		JOIN ansible_inventory_groups g ON g.inventory_id = h.inventory_id
		JOIN ansible_inventories i ON i.id = h.inventory_id
		WHERE m.ansible_inventory_host_id = h.id AND m.ansible_inventory_group_id = g.id
		  AND m.reported_by IS NULL
		  AND (i.type = 'vcs' OR (h.source_id IS NOT NULL AND g.source_id IS NOT NULL))`).Error; err != nil {
		return fmt.Errorf("backfilling inventory membership provenance: %w", err)
	}
	return nil
}

func backfillExecutionAttempts(db *gorm.DB) error {
	if err := db.Exec(`UPDATE runner_job_executions e SET attempt = j.attempt FROM ansible_jobs j
		WHERE e.job_type = 'ansible_job' AND e.attempt = 0 AND e.job_id = j.id
		  AND e.runner_id = j.runner_id AND e.started_at = j.started_at AND j.attempt > 0`).Error; err != nil {
		return fmt.Errorf("backfilling execution attempts from jobs: %w", err)
	}
	// The claim writes started_at before any token for it can be issued. Earlier tokens can still be
	// stored after expiry, so use only tokens issued since this execution started by its launcher.
	if err := db.Exec(`WITH evidence AS (
		SELECT e.id, min(a.attempt) AS attempt
		FROM runner_job_executions e
		JOIN api_keys k ON k.kind = 'job' AND k.created_at >= e.started_at
		  AND k.scopes @> jsonb_build_array('job:ansible_job:' || e.job_id || ':*', 'job-runner:' || e.runner_id)
		CROSS JOIN LATERAL jsonb_array_elements_text(k.scopes) AS scope(value)
		CROSS JOIN LATERAL (
		  SELECT substring(scope.value FROM '^job-attempt:([1-9][0-9]{0,17})$')::bigint AS attempt
		) a
		WHERE e.job_type = 'ansible_job' AND e.attempt = 0 AND a.attempt IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM ansible_jobs j WHERE j.id = e.job_id)
		GROUP BY e.id HAVING count(DISTINCT a.attempt) = 1
	)
	UPDATE runner_job_executions e SET attempt = evidence.attempt FROM evidence WHERE e.id = evidence.id`).Error; err != nil {
		return fmt.Errorf("backfilling deleted job execution attempts from tokens: %w", err)
	}
	// Keep an unknown execution open. Workflow cancellation uses its existing stop deadline instead
	// of treating a report of an arbitrary attempt as confirmation that the execution stopped.
	var unknown int64
	if err := db.Model(&models.RunnerJobExecution{}).
		Where("job_type = ? AND attempt = 0 AND finished_at IS NULL AND status = ?", models.JobTypeAnsibleJob, models.JobExecutionStatusRunning).
		Count(&unknown).Error; err != nil {
		return fmt.Errorf("counting executions with an unknown attempt: %w", err)
	}
	if unknown != 0 {
		logger.Warnf("Kept %d Ansible execution(s) running because their attempts could not be determined", unknown)
	}
	return nil
}

// rebuildLegacyIndexes drops the legacy single-column unique indexes that made names globally unique
// by accident, so AutoMigrate recreates them as the intended composite (scope, name) indexes. Once an
// index covers its scope column it is left alone.
func rebuildLegacyIndexes(db *gorm.DB) error {
	var errs []error
	for _, ix := range []struct{ name, scope string }{
		{"idx_inventory_host", "inventory_id"},
		{"idx_inventory_group", "inventory_id"},
		{"idx_project_playbook", "project_id"},
		{"idx_project_template", "project_id"},
		{"idx_project_workspace", "project_id"},     // AUD-019
		{"idx_runner_org_name", "organization_id"},  // AUD-019
		{"idx_org_credential", "organization_id"},   // AUD-019
		{"idx_org_inventory", "organization_id"},    // AUD-019
		{"idx_org_notification", "organization_id"}, // AUD-137
	} {
		var indexdef string
		if err := db.Raw(`SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?`, ix.name).
			Scan(&indexdef).Error; err != nil {
			errs = append(errs, fmt.Errorf("inspecting index %s: %w", ix.name, err))
			continue
		}
		if indexdef == "" || strings.Contains(indexdef, ix.scope) {
			continue
		}
		if err := db.Exec("DROP INDEX IF EXISTS " + ix.name).Error; err != nil {
			errs = append(errs, fmt.Errorf("dropping legacy index %s: %w", ix.name, err))
			continue
		}
		logger.Infof("Dropped legacy single-column index %s; AutoMigrate rebuilds it as composite (%s, name)", ix.name, ix.scope)
	}
	return errors.Join(errs...)
}

// relaxPlaybookID drops NOT NULL on ansible_jobs.playbook_id, which ad hoc jobs leave empty and which
// AutoMigrate never relaxes, only while the column still has it.
func relaxPlaybookID(db *gorm.DB) error {
	var nullable string
	if err := db.Raw(`SELECT is_nullable FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'ansible_jobs' AND column_name = 'playbook_id'`).
		Scan(&nullable).Error; err != nil {
		return fmt.Errorf("inspecting ansible_jobs.playbook_id: %w", err)
	}
	if nullable != "NO" {
		return nil
	}
	return db.Exec(`ALTER TABLE ansible_jobs ALTER COLUMN playbook_id DROP NOT NULL`).Error
}

// backfillVariableSetsGlobal reconstructs the TFE global flag that legacy rows encoded in scope
// (AUD-150): an org-owned set applied to every workspace only with scope 'organization' and no
// attachments. Then scope is normalized to ownership.
func backfillVariableSetsGlobal(db *gorm.DB) error {
	if err := db.Exec(`UPDATE variable_sets SET global = true
		WHERE project_id IS NULL AND scope = 'organization'
		  AND NOT EXISTS (SELECT 1 FROM variable_set_projects vsp WHERE vsp.variable_set_id = variable_sets.id)
		  AND NOT EXISTS (SELECT 1 FROM variable_set_workspaces vsw WHERE vsw.variable_set_id = variable_sets.id)`).Error; err != nil {
		return fmt.Errorf("backfilling variable_sets.global: %w", err)
	}
	if err := db.Exec(`UPDATE variable_sets SET scope = CASE WHEN project_id IS NULL THEN 'organization' ELSE 'project' END`).Error; err != nil {
		return fmt.Errorf("normalizing variable_sets.scope to ownership: %w", err)
	}
	return nil
}

// attachProjectOwnedSets attaches every project-owned variable set to its project. Such a set applied to
// its whole project before attachments decided its reach, so this keeps the reach it had. It must never
// run again: a set without the attachment is one its owner narrowed, or created that way.
//
// The other attachments such sets carry, to workspaces and to projects that do not own them, had no
// effect. A workspace would now change which of two sets wins a key there, and a project that is not the
// owner is one the set can never apply to. They are removed, and logged so an owner who meant a workspace
// can add it again.
//
// Only an organization's set can be global, so an owned set stored as global is stored as not global. Its
// reach stays the same, and it could never apply everywhere should it lose its owner.
func (m *migration) attachProjectOwnedSets(db *gorm.DB) error {
	removed, err := removeUnreadAttachments(db)
	if err != nil {
		return err
	}
	var cleared []struct{ ID, Name string }
	if err := db.Raw(`UPDATE variable_sets SET global = false WHERE project_id IS NOT NULL AND global RETURNING id, name`).Scan(&cleared).Error; err != nil {
		return fmt.Errorf("clearing the global setting of project-owned variable sets: %w", err)
	}
	m.afterCommit = append(m.afterCommit, func() {
		for _, r := range removed {
			logger.Infof("Removed an attachment that had no effect: project-owned variable set %s (%q), %s %s",
				r.SetID, r.SetName, r.Type, r.ID)
		}
		for _, s := range cleared {
			logger.Infof("Stored project-owned variable set %s (%q) as not global: it applies only within its project", s.ID, s.Name)
		}
	})
	if err := db.Exec(`INSERT INTO variable_set_projects (variable_set_id, project_id, created_at)
		SELECT id, project_id, now() FROM variable_sets WHERE project_id IS NOT NULL
		ON CONFLICT DO NOTHING`).Error; err != nil {
		return fmt.Errorf("attaching project-owned variable sets to their project: %w", err)
	}
	return nil
}

// unreadAttachment is a removed attachment; Type is "workspace" or "project".
type unreadAttachment struct{ SetID, SetName, Type, ID string }

func removeUnreadAttachments(db *gorm.DB) ([]unreadAttachment, error) {
	var workspaces, projects []unreadAttachment
	if err := db.Raw(`DELETE FROM variable_set_workspaces w USING variable_sets s
		WHERE s.id = w.variable_set_id AND s.project_id IS NOT NULL
		RETURNING s.id AS set_id, s.name AS set_name, 'workspace' AS type, w.workspace_id AS id`).Scan(&workspaces).Error; err != nil {
		return nil, fmt.Errorf("removing the workspace attachments of project-owned variable sets: %w", err)
	}
	if err := db.Raw(`DELETE FROM variable_set_projects p USING variable_sets s
		WHERE s.id = p.variable_set_id AND s.project_id <> p.project_id
		RETURNING s.id AS set_id, s.name AS set_name, 'project' AS type, p.project_id::text AS id`).Scan(&projects).Error; err != nil {
		return nil, fmt.Errorf("removing the attachments of project-owned variable sets to other projects: %w", err)
	}
	return append(workspaces, projects...), nil
}

// backfillRunTriggers marks applied runs as already fired, so the run-trigger worker only queues
// downstream runs for applies after the cutover. In its bounded form (the marker column predates the
// ledger) it leaves applies within the hour before the stored cutoff for the worker to deliver.
func (m *migration) backfillRunTriggers(db *gorm.DB) error {
	q := `UPDATE runs SET run_triggers_fired_at = COALESCE(completed_at, updated_at)
		WHERE status = 'applied' AND run_triggers_fired_at IS NULL`
	var args []any
	if m.seed.RunTriggersBounded {
		q += ` AND COALESCE(completed_at, updated_at) < ?`
		args = append(args, m.seed.CutoverCutoff)
	}
	return db.Exec(q, args...).Error
}

// terminalStatuses are the statuses the notification worker treats as finished, per table
// (core/repository/ansible_notification.go): the cutover marks exactly what the worker would deliver.
var terminalStatuses = map[string]string{
	"ansible_jobs":          "'successful', 'failed', 'error', 'canceled'",
	"ansible_workflow_jobs": "'successful', 'failed', 'canceled'",
}

// backfillNotificationMarkers marks jobs and workflow jobs notified for transitions that already
// happened, so the notification worker fires only on later ones. A job counts as finished when the
// worker would treat it so, by its status, even when it never started or stored no finish time. In
// its bounded form a finish within the hour before the stored cutoff stays pending; a finished job's
// start is always marked, because the worker delivers starts only for running jobs.
func (m *migration) backfillNotificationMarkers(db *gorm.DB) error {
	for _, table := range []string{"ansible_jobs", "ansible_workflow_jobs"} {
		terminal := "status IN (" + terminalStatuses[table] + ")"
		started := `UPDATE ` + table + ` SET notified_started_at = COALESCE(started_at, created_at)
			WHERE notified_started_at IS NULL AND (` + terminal + ` OR started_at IS NOT NULL)`
		finished := `UPDATE ` + table + ` SET notified_finished_at = COALESCE(finished_at, updated_at)
			WHERE notified_finished_at IS NULL AND (` + terminal + ` OR finished_at IS NOT NULL)`
		var args []any
		if m.seed.NotificationsBounded {
			started += ` AND (` + terminal + ` OR finished_at IS NOT NULL OR COALESCE(started_at, created_at) < ?)`
			finished += ` AND COALESCE(finished_at, updated_at) < ?`
			args = append(args, m.seed.CutoverCutoff)
		}
		if err := db.Exec(started, args...).Error; err != nil {
			return fmt.Errorf("marking %s start notifications: %w", table, err)
		}
		if err := db.Exec(finished, args...).Error; err != nil {
			return fmt.Errorf("marking %s finish notifications: %w", table, err)
		}
	}
	return nil
}

// backfillJobPlaybookNames gives a job that has no playbook_name the name of the playbook it still
// links to, so the job keeps naming it once the playbook is deleted. It runs on every start and
// never changes a name a job already has.
func backfillJobPlaybookNames(db *gorm.DB) error {
	res := db.Exec(`UPDATE ansible_jobs SET playbook_name = p.name FROM ansible_playbooks p
		WHERE ansible_jobs.playbook_id = p.id AND COALESCE(ansible_jobs.playbook_name, '') = ''`)
	if res.Error != nil {
		return fmt.Errorf("backfilling ansible_jobs.playbook_name: %w", res.Error)
	}
	if res.RowsAffected > 0 {
		logger.Infof("Backfilled ansible_jobs.playbook_name for %d jobs", res.RowsAffected)
	}
	return nil
}

// copyTemplateCredentials fills a template's credential set from its legacy credential_id, only where
// the set has no credential of that type: a curated set is the user's own choice. The legacy column
// stays in place.
func copyTemplateCredentials(db *gorm.DB) error {
	return db.Exec(`
		INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id)
		SELECT t.id, t.credential_id
		FROM ansible_job_templates t
		JOIN ansible_credentials c ON c.id = t.credential_id
		WHERE t.credential_id IS NOT NULL
		  AND NOT EXISTS (
		    SELECT 1 FROM ansible_job_template_credentials tc
		    JOIN ansible_credentials attached ON attached.id = tc.ansible_credential_id
		    WHERE tc.ansible_job_template_id = t.id AND attached.type = c.type
		  )
		ON CONFLICT DO NOTHING`).Error
}

// copyJobCredentials restores a historical job's own legacy credential into its credential set, which
// governs a relaunch. A job that already has a set is never touched, and nothing is inferred from the
// template, whose credentials may have changed since. The legacy column stays in place.
func copyJobCredentials(db *gorm.DB) error {
	return db.Exec(`
		INSERT INTO ansible_job_credentials (ansible_job_id, ansible_credential_id)
		SELECT j.id, j.credential_id FROM ansible_jobs j
		JOIN ansible_credentials c ON c.id = j.credential_id
		WHERE j.credential_id IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM ansible_job_credentials jc WHERE jc.ansible_job_id = j.id)
		ON CONFLICT DO NOTHING`).Error
}

// widenSharedCredentials makes the credentials that several projects can already be using
// organization-wide, now that a project's credential serves that project alone: those of each
// organization's default project, where earlier releases put a credential created without a project (the
// project the default project step chose, which runs first, also when it was renamed), and
// those a job template or an inventory source of another project uses. An organization-wide inventory's
// source may use any credential of the organization, so it needs none widened. Naming a credential
// without authenticating with it does not count either: a workflow node's, one of a type its source
// refuses, or one left on an Azure source that signs in without a credential. It returns a line for each
// credential with what widened it, to log once the change is committed.
func widenSharedCredentials(db *gorm.DB) ([]string, error) {
	keyless, err := keylessAzureSources(db)
	if err != nil {
		return nil, err
	}
	var shared []struct{ ID, Uses string }
	if err := db.Raw(`
		SELECT c.id, string_agg(u.what, ', ' ORDER BY u.what) AS uses
		FROM ansible_credentials c
		JOIN (
			SELECT default_project_id AS project_id, id AS organization_id, NULL::uuid AS credential_id, 'default project ' || default_project_id AS what
			FROM organizations WHERE default_project_id IS NOT NULL
			UNION ALL
			SELECT t.project_id, p.organization_id, tc.ansible_credential_id, 'job template ' || t.id
			FROM ansible_job_template_credentials tc
			JOIN ansible_job_templates t ON t.id = tc.ansible_job_template_id
			JOIN projects p ON p.id = t.project_id
			UNION ALL
			SELECT i.project_id, i.organization_id, s.credential_id, 'inventory source ' || s.id
			FROM ansible_inventory_sources s
			JOIN ansible_inventories i ON i.id = s.inventory_id
			JOIN ansible_credentials used ON used.id = s.credential_id AND used.type = s.type
			WHERE i.project_id IS NOT NULL AND s.type IN ('aws', 'azure', 'gcp', 'vmware')
				AND s.id::text NOT IN ?
		) u ON u.organization_id = c.organization_id
			AND ((u.credential_id IS NULL AND u.project_id = c.project_id)
				OR (u.credential_id = c.id AND u.project_id <> c.project_id))
		WHERE c.project_id IS NOT NULL
		GROUP BY c.id ORDER BY c.id`, keyless).Scan(&shared).Error; err != nil {
		return nil, fmt.Errorf("finding the credentials several projects use: %w", err)
	}
	widened := make([]string, 0, len(shared))
	for _, credential := range shared {
		if err := db.Exec(`UPDATE ansible_credentials SET project_id = NULL WHERE id = ?`, credential.ID).Error; err != nil {
			return nil, fmt.Errorf("making credential %s organization-wide: %w", credential.ID, err)
		}
		widened = append(widened, fmt.Sprintf("Made Ansible credential %s organization-wide: %s", credential.ID, credential.Uses))
	}
	return widened, nil
}

// keylessAzureSources lists the Azure sources whose sync never signs in with the credential they name:
// their method uses none, or their configuration cannot be read. The nil UUID, which no source has,
// keeps the list usable in a NOT IN when there are none.
func keylessAzureSources(db *gorm.DB) ([]string, error) {
	var sources []struct {
		ID     string
		Config []byte
	}
	if err := db.Raw(`SELECT id, COALESCE(config, '{}'::jsonb) AS config FROM ansible_inventory_sources WHERE type = 'azure' AND credential_id IS NOT NULL`).Scan(&sources).Error; err != nil {
		return nil, fmt.Errorf("reading the Azure inventory sources: %w", err)
	}
	keyless := []string{uuid.Nil.String()}
	for _, source := range sources {
		var stored models.InventorySourceConfig
		if err := stored.Scan(source.Config); err != nil {
			keyless = append(keyless, source.ID)
			continue
		}
		config, err := stored.Azure()
		method := config.AuthMethod
		if err != nil || method == models.AzureAuthManagedIdentity || method == models.AzureAuthWorkloadID || method == models.AzureAuthOIDC {
			keyless = append(keyless, source.ID)
		}
	}
	return keyless, nil
}

// resetCloudSourceOptions stores on every existing AWS, Azure and GCP inventory source what its syncs
// did while the address and grouping options had no effect: the automatic address and no groups
// beyond those of its config. It runs once, so an option set afterwards is kept. A VMware source is
// left alone, because its generator still reads none of them.
func resetCloudSourceOptions(db *gorm.DB) error {
	return db.Exec(`UPDATE ansible_inventory_sources
		SET hostname_var = 'auto', group_by_region = false, group_by_availability_zone = false,
		    group_by_instance_id = false, group_by_tag = ''
		WHERE type IN ('aws', 'azure', 'gcp')`).Error
}

// enableExistingLaunchPrompts turns prompt on launch on for every job template and workflow that
// exists, whatever a workflow stored, because launches could change these values before the flags
// were enforced. It runs once, so a flag turned off afterwards stays off.
func enableExistingLaunchPrompts(db *gorm.DB) error {
	if err := db.Exec(`UPDATE ansible_job_templates
		SET ask_variables_on_launch = true, ask_limit_on_launch = true, ask_tags_on_launch = true, ask_skip_tags_on_launch = true`).Error; err != nil {
		return fmt.Errorf("enabling launch prompts on job templates: %w", err)
	}
	if err := db.Exec(`UPDATE ansible_workflows SET ask_variables_on_launch = true`).Error; err != nil {
		return fmt.Errorf("enabling the variables prompt on workflows: %w", err)
	}
	return nil
}

// consolidateTemplateSchedules turns the embedded per-template cron fields, which nothing executed,
// into real schedules and switches the embedded flag off. After the first run no template has the flag.
func consolidateTemplateSchedules(db *gorm.DB) error {
	if err := db.Exec(`
		INSERT INTO ansible_schedules (id, organization_id, name, description, type, status, job_template_id, cron_expression, timezone, config, created_at, updated_at)
		SELECT uuid_generate_v4(), p.organization_id, left('Migrated: ' || t.name, 255),
		       'Migrated from the job template''s embedded schedule fields',
		       'job_template', 'enabled', t.id, t.schedule_cron, 'UTC', '{}', NOW(), NOW()
		FROM ansible_job_templates t
		JOIN projects p ON p.id = t.project_id AND p.deleted_at IS NULL
		WHERE t.schedule_enabled = true AND t.schedule_cron <> ''
		  AND NOT EXISTS (SELECT 1 FROM ansible_schedules s WHERE s.job_template_id = t.id)`).Error; err != nil {
		return fmt.Errorf("migrating embedded template schedules: %w", err)
	}
	if err := db.Exec(`UPDATE ansible_job_templates SET schedule_enabled = false WHERE schedule_enabled = true`).Error; err != nil {
		return fmt.Errorf("clearing embedded template schedule flags: %w", err)
	}
	return nil
}

// materializeStateHistory materializes the outputs and resources of legacy state versions from the
// unmapped state_data column. Each version is written in one transaction, so it is fully materialized
// or untouched. The column is never dropped: the materialized rows are a projection, not a copy of
// the state. A version that fails is logged and left for the next start.
func (m *migration) materializeStateHistory(db *gorm.DB) error {
	present, err := columnExists(db, "state_versions", "state_data")
	if err != nil || !present {
		return err
	}
	type pendingRow struct {
		ID        string
		StateData []byte
	}
	var rows []pendingRow
	if err := db.Raw(`SELECT id, state_data FROM state_versions
		WHERE state_data IS NOT NULL AND state_data::text NOT IN ('null', '{}')
		  AND NOT EXISTS (SELECT 1 FROM state_version_resources r WHERE r.state_version_id = state_versions.id)
		  AND NOT EXISTS (SELECT 1 FROM state_version_outputs o WHERE o.state_version_id = state_versions.id)`).
		Scan(&rows).Error; err != nil {
		return fmt.Errorf("selecting legacy state versions to materialize: %w", err)
	}
	materialized := 0
	for _, row := range rows {
		var sd map[string]any
		if err := json.Unmarshal(row.StateData, &sd); err != nil {
			logger.Warnf("Legacy state version %s: parsing state_data: %v", row.ID, err)
			continue
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			mat := statesvc.NewMaterializer(
				repository.NewStateVersionOutputRepository(tx),
				repository.NewStateVersionResourceRepository(tx),
				m.opts.StateCrypto,
			)
			if err := mat.Materialize(row.ID, sd); err != nil {
				return err
			}
			return m.at("in:state_version:" + row.ID)
		})
		if err != nil {
			logger.Warnf("Legacy state version %s: materializing: %v", row.ID, err)
			continue
		}
		materialized++
	}
	if materialized > 0 {
		logger.Infof("Materialized outputs and resources for %d legacy state version(s)", materialized)
	}
	return nil
}

// initializeResourceCounts gives a workspace counted before resource_count existed the number of
// managed resources in its latest state version. It is recorded, because every state version written
// or materialized later sets the count itself (SyncWorkspaceResourceCount). It changes only rows whose
// count is 0 and wrong: an emptied workspace has resources in old versions and none in the latest.
func initializeResourceCounts(db *gorm.DB) error {
	res := db.Exec(`
		UPDATE workspaces w SET resource_count = latest.n
		FROM workspaces z
		CROSS JOIN LATERAL (SELECT id FROM state_versions WHERE workspace_id = z.id ORDER BY version DESC LIMIT 1) sv
		CROSS JOIN LATERAL (SELECT count(*) AS n FROM state_version_resources WHERE state_version_id = sv.id AND mode = 'managed') latest
		WHERE z.id = w.id AND z.deleted_at IS NULL AND z.resource_count = 0 AND latest.n > 0`)
	if res.Error != nil {
		return fmt.Errorf("initializing workspace resource counts: %w", res.Error)
	}
	if res.RowsAffected > 0 {
		logger.Infof("Initialized the resource count of %d workspace(s) from their latest state", res.RowsAffected)
	}
	return nil
}

// sealBatch is how many notification channel configurations one round of sealNotificationConfigs reads.
const sealBatch = 200

// sealNotificationConfigs seals the notification channel configurations that are stored unsealed:
// the rows written before configurations were sealed, and rows written while no encryption key was
// configured. It runs at every start of the API that has the key and touches only such rows, in
// batches by id. A row another session changes between the read and the write is left to that
// session, which writes it sealed, and is counted. A row without a configuration (SQL NULL) holds
// nothing to seal. A stored JSON string that is no sealed document is nothing the API wrote; it is
// reported and left as it is.
func (m *migration) sealNotificationConfigs(db *gorm.DB) error {
	key := m.opts.NotificationCrypto
	if key == nil {
		return nil
	}
	sealed, skipped := 0, 0
	last := uuid.Nil
	for {
		var rows []struct {
			ID             uuid.UUID
			OrganizationID uuid.UUID
			Config         string
		}
		if err := db.Raw(`SELECT id, organization_id, config::text AS config FROM ansible_notification_templates
			WHERE config IS NOT NULL AND jsonb_typeof(config) <> 'string' AND id > ? ORDER BY id LIMIT ?`, last, sealBatch).Scan(&rows).Error; err != nil {
			return fmt.Errorf("reading notification channel configurations: %w", err)
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			last = row.ID
			stored, err := ansible.SealNotificationConfig(key, row.OrganizationID, row.ID, []byte(row.Config))
			if err != nil {
				return fmt.Errorf("notification template %s: %w", row.ID, err)
			}
			res := db.Exec(`UPDATE ansible_notification_templates SET config = ?::jsonb
				WHERE id = ? AND config = ?::jsonb`, string(stored), row.ID, row.Config)
			if res.Error != nil {
				return fmt.Errorf("storing the sealed configuration of notification template %s: %w", row.ID, res.Error)
			}
			if res.RowsAffected == 1 {
				sealed++
			} else {
				skipped++
			}
		}
	}
	var foreign int64
	if err := db.Raw(`SELECT count(*) FROM ansible_notification_templates
		WHERE jsonb_typeof(config) = 'string' AND left(config #>> '{}', ?) <> ?`, len(ansible.SealedNotificationConfigPrefix), ansible.SealedNotificationConfigPrefix).Scan(&foreign).Error; err != nil {
		return fmt.Errorf("counting notification channel configurations: %w", err)
	}
	if sealed > 0 || skipped > 0 {
		logger.Infof("Sealed the stored configuration of %d notification channels; %d changed meanwhile and were left to their writer", sealed, skipped)
	}
	if foreign > 0 {
		logger.Warnf("%d notification channels hold a stored configuration that is neither settings nor a sealed document; they were left as they are", foreign)
	}
	return nil
}

// clearCredentialDefaults makes the become user root and the port 22 that earlier releases stored on
// every credential none (#1626). No job used either value, and a typed one cannot be told from the
// default. Another user or port was typed by somebody and stays. The step runs once, so a root or 22
// stored after it is somebody's choice.
func clearCredentialDefaults(db *gorm.DB) error {
	if err := db.Exec(`UPDATE ansible_credentials SET ssh_become_user = '' WHERE ssh_become_user = 'root'`).Error; err != nil {
		return fmt.Errorf("clearing the default become user: %w", err)
	}
	if err := db.Exec(`UPDATE ansible_credentials SET ssh_port = 0 WHERE ssh_port = 22`).Error; err != nil {
		return fmt.Errorf("clearing the default port: %w", err)
	}
	return nil
}

// clearHostDefaultPort empties the port 22 that earlier releases stored by default on every
// inventory host (#1661): a chosen 22 cannot be told from the default, while any other port was
// chosen and stays. The step runs once, so a 22 saved after it survives later starts.
func clearHostDefaultPort(db *gorm.DB) error {
	if err := db.Exec(`UPDATE ansible_inventory_hosts SET port = NULL WHERE port = 22`).Error; err != nil {
		return fmt.Errorf("clearing the default port of inventory hosts: %w", err)
	}
	return nil
}

// deleteOrphanedWorkItems removes the work items that organizations, projects and workspaces left behind when
// they were deleted before their deletes removed them (#1497). The table has no foreign key to them. A run
// goes only with its workspace, so a missing run is a deleted workspace. A work item that names no project or
// no run has none by design, and is not judged by it.
func deleteOrphanedWorkItems(db *gorm.DB) error {
	if err := db.Exec(`DELETE FROM work_items w
		WHERE NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = w.organization_id)
		OR (w.project_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.id = w.project_id))
		OR (w.run_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.id = w.run_id))`).Error; err != nil {
		return fmt.Errorf("deleting orphaned work items: %w", err)
	}
	return nil
}

// workspaceVCSDefaultBranch preserves every named branch and normalizes unset branches to empty.
func workspaceVCSDefaultBranch(db *gorm.DB) error {
	if err := db.Exec("UPDATE workspaces SET vcs_branch = '' WHERE vcs_branch IS NULL").Error; err != nil {
		return fmt.Errorf("normalizing unset workspace branches: %w", err)
	}
	return nil
}

// backfillDefaultProjects prefers the name used by older releases. When that name is absent,
// the oldest project is the initial project. An already-retired organization can still be
// restored, so consider the projects retired with it as well.
func backfillDefaultProjects(db *gorm.DB) error {
	return db.Exec(`
		UPDATE organizations o
		SET default_project_id = (
			SELECT p.id
			FROM projects p
			WHERE p.organization_id = o.id
				AND ((o.deleted_at IS NULL AND p.deleted_at IS NULL)
					OR (o.deleted_at IS NOT NULL AND p.deleted_with = o.id::text))
			ORDER BY (p.name = 'default') DESC, p.created_at, p.id
			LIMIT 1
		)
		WHERE o.default_project_id IS NULL`).Error
}
