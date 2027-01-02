// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// Options configure one migration.
type Options struct {
	// SkipUnversioned leaves a database without a recorded version untouched: the first upgrade onto
	// the version gate runs through the API's own start. The chart's migration Job sets it.
	SkipUnversioned bool
	// RefuseAuditLegacyRename refuses the one-time rename of the audit table from before the audit trail
	// (models.AuditIntegrityOptions): a run that would make it fails before it records any version or
	// runs any step. The migrate command sets it, because it may run while the previous release's API
	// still serves.
	RefuseAuditLegacyRename bool
	// StateCrypto encrypts sensitive outputs while legacy state history is materialized; nil keeps
	// them in plaintext, as without an encryption key.
	StateCrypto *crypto.CryptoService
	// NotificationCrypto seals the notification channel configurations that are stored unsealed. It
	// is the key the API reads them with, and only the API's own start passes it: a migration that
	// may run while the previous release's API still serves leaves it nil and seals nothing.
	NotificationCrypto *crypto.CryptoService

	// OpenObjectStore opens the object store that the first start reads recent objects of, to prove the
	// configured keys against what is stored. The API and the migrate command set it, because they link
	// every backend; without it only S3 is opened. The orchestrator links no Azure code (the objectstore
	// linkage test), so it passes nothing.
	OpenObjectStore func(context.Context) (storage.Client, error)

	// TwoRole turns on two-role protection; nil migrates and serves with one login.
	TwoRole *TwoRole

	// hook, set only by tests in this package, runs at each named point of the sequence; an error it
	// returns fails the migration there. connHook, also test-only, runs before each recorded step's
	// transaction with the migrating session.
	hook     func(point string) error
	connHook func(point string, conn *gorm.DB) error
}

// ErrSkippedUnversioned reports a migration that SkipUnversioned left untouched.
var ErrSkippedUnversioned = errors.New("the database records no schema version, so this run leaves it untouched: " +
	"the first upgrade onto the version gate runs through the API's own start, with the Recreate strategy")

// Migrate brings the database to this release's schema under the global migration lock. One-time data
// steps are recorded in the ledger in the transaction that runs them, so a start interrupted anywhere
// finishes them next time. The version is published only after every mandatory step succeeded. A
// database a newer release migrated, or started migrating, is refused before anything changes.
func Migrate(ctx context.Context, db *gorm.DB, opts Options) error {
	version, err := BinaryVersion()
	if err != nil {
		return err
	}
	return withLockedSession(ctx, db, opts.TwoRole != nil, func(conn *gorm.DB) error {
		if opts.TwoRole != nil {
			if err := checkMigrationLogin(conn, opts.TwoRole.MigrationLogin); err != nil {
				return err
			}
			// Before the recorded version is read, while the path still lists pg_catalog only.
			if err := models.CheckMigrationRecords(ctx, conn, opts.TwoRole.Runtime); err != nil {
				return fmt.Errorf("two-role protection: %w", err)
			}
			// Only the checked, pinned session needs public for unqualified migration statements.
			if err := conn.Exec("SET search_path = public, pg_temp").Error; err != nil {
				return fmt.Errorf("enabling the migration search path: %w", err)
			}
		}
		published, inProgress, err := RecordedVersion(ctx, conn)
		if err != nil {
			return err
		}
		m := &migration{conn: conn, pool: db, opts: opts, publishedVersion: published}
		if err := CheckVersion(version, published, inProgress); err != nil {
			return err
		}
		if opts.SkipUnversioned && published == 0 {
			return ErrSkippedUnversioned
		}
		if err := m.checkEncryptionKeys(ctx); err != nil {
			return err
		}
		// A run that may meet the previous release's API makes the audit checks that would refuse it
		// (a missing schema, a trail in another schema, the one-time rename) before it records
		// anything, so the previous release can still start.
		if opts.RefuseAuditLegacyRename {
			if err := models.AuditPreflight(ctx, conn); err != nil {
				return fmt.Errorf("audit integrity step: %w", err)
			}
		}
		if err := m.at("locked"); err != nil {
			return err
		}
		// The version table and the in-progress version come first, so an older binary is refused
		// from before the ledger or any other DDL of this migration exists.
		if err := markInProgress(conn, version); err != nil {
			return err
		}
		if err := m.at("in-progress"); err != nil {
			return err
		}
		if err := ensureLedger(conn, m.at); err != nil {
			return err
		}
		if err := m.at("seeded"); err != nil {
			return err
		}
		if m.seed, err = readSeed(conn); err != nil {
			return err
		}
		if m.applied, err = appliedSteps(conn); err != nil {
			return err
		}
		for _, s := range m.sequence(ctx) {
			if err := m.run(s); err != nil {
				return err
			}
		}
		if err := m.at("before-publish"); err != nil {
			return err
		}
		if err := publish(conn, version); err != nil {
			return err
		}
		logger.Infof("Database migrations completed successfully (schema version %d)", version)
		return nil
	})
}

type stepKind int

const (
	mandatory  stepKind = iota // its error stops the migration
	bestEffort                 // its error is logged and the migration continues; it runs again next start
	recorded                   // runs once, in one transaction with its ledger row; its error stops the migration
)

type step struct {
	name string
	kind stepKind
	run  func(db *gorm.DB) error
	// when, for a recorded step, reports whether there is anything to do; without it the step always
	// runs. A recorded step with nothing to do is recorded without running.
	when func(db *gorm.DB) (bool, error)
}

type migration struct {
	conn *gorm.DB
	// pool is the database pool Migrate was given; the audit integrity step takes a connection of its
	// own from it, beside the session that holds the migration lock.
	pool             *gorm.DB
	opts             Options
	publishedVersion int
	encryptionKeys   []models.EncryptionKey
	// existing says that an earlier start of any release created this database's tables.
	existing bool
	seed     seedState
	applied  map[string]bool
	// afterCommit holds what the running recorded step wants done once its transaction has committed,
	// such as logging what it removed: a step that rolls back has removed nothing.
	afterCommit []func()
}

func (m *migration) at(point string) error {
	if m.opts.hook == nil {
		return nil
	}
	return m.opts.hook(point)
}

func (m *migration) run(s step) error {
	switch s.kind {
	case recorded:
		if m.applied[s.name] {
			return nil
		}
		if m.opts.connHook != nil {
			if err := m.opts.connHook("before:"+s.name, m.conn); err != nil {
				return err
			}
		}
		m.afterCommit = nil
		err := m.conn.Transaction(func(tx *gorm.DB) error {
			if err := checkLockHeld(tx); err != nil {
				return err
			}
			needed := true
			if s.when != nil {
				var err error
				if needed, err = s.when(tx); err != nil {
					return err
				}
			}
			if needed {
				if err := s.run(tx); err != nil {
					return err
				}
				if err := m.at("in:" + s.name); err != nil {
					return err
				}
			}
			return recordStep(tx, s.name)
		})
		if err != nil {
			return fmt.Errorf("running migration step %s: %w", s.name, err)
		}
		m.applied[s.name] = true
		for _, f := range m.afterCommit {
			f()
		}
		return m.at("after:" + s.name)
	case bestEffort:
		if err := s.run(m.conn); err != nil {
			logger.Warnf("Migration step %s: %v", s.name, err)
		}
		return m.at("after:" + s.name)
	case mandatory:
		fallthrough
	default:
		if err := s.run(m.conn); err != nil {
			return fmt.Errorf("running migration step %s: %w", s.name, err)
		}
		return m.at("after:" + s.name)
	}
}

// Recorded step names. They are part of the catalogue golden file: a change to what a step does gets a
// new name, so it runs once more on every database.
const (
	stepVariableSetsGlobal      = "variable_sets_global"
	stepRunTriggersFiredAt      = "runs_run_triggers_fired_at"
	stepQueuedAt                = "ansible_jobs_queued_at"
	stepNotificationMarkers     = "notification_markers"
	stepTemplateCredentialSets  = "ansible_job_template_credential_sets" //nolint:gosec // G101: a step name, not a credential
	stepJobCredentialSets       = "ansible_job_credential_sets"          //nolint:gosec // G101: a step name, not a credential
	stepSharedCredentials       = "ansible_shared_credentials"           //nolint:gosec // G101: a step name, not a credential
	stepProjectOwnedSets        = "project_owned_variable_set_attachments"
	stepCloudSourceOptions      = "cloud_inventory_source_options"
	stepResourceCount           = "workspace_latest_resource_count"
	stepNameAutoMigrate         = "auto_migrate"
	stepNameCancelLegacySyncs   = "cancel_legacy_syncs"
	stepNameRewriteSyncWarnings = "rewrite_stored_sync_warnings"
	stepNameOnlineIndexes       = "online_indexes"
	stepNameAuditIntegrity      = "audit_integrity"
	stepWorkspaceNames          = "workspace_names_in_organization"
	stepLaunchPrompts           = "launch_prompts"
	stepCredentialDefaults      = "ansible_credential_defaults_to_none" //nolint:gosec // G101: a step name, not a credential
	stepHostDefaultPort         = "ansible_host_default_port_to_none"
	stepWorkspaceVCSBranch      = "workspace_vcs_default_branch" //nolint:gosec // G101: a step name, not a credential
	stepOrphanedWorkItems       = "work_items_without_parent"
	stepNameIdentityLeaseSeed   = "identity_sweep_lease_seed"
	stepDefaultProject          = "default_project"
)

// sequence is the migration, in order. Mandatory and recorded steps stop the migration on error;
// best-effort steps keep the warn-and-continue behavior they always had, because a boot must not fail
// on legacy data conflicts, and none of them drops data.
func (m *migration) sequence(ctx context.Context) []step {
	return []step{
		{name: "uuid_ossp", kind: mandatory, run: func(db *gorm.DB) error {
			return db.Exec(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`).Error
		}},
		{name: "encryption_key_record", kind: mandatory, run: func(db *gorm.DB) error {
			return db.Transaction(m.registerEncryptionKeys)
		}},
		{name: "legacy_composite_indexes", kind: bestEffort, run: rebuildLegacyIndexes},
		{name: stepNameAutoMigrate, kind: mandatory, run: m.migrateModels},
		{name: stepDefaultProject, kind: recorded, run: backfillDefaultProjects},
		// The identity sweep's lease row, which an existing installation already has (#1128, D3).
		{name: stepNameIdentityLeaseSeed, kind: mandatory, run: models.EnsureIdentitySweepLease},
		{name: stepLaunchPrompts, kind: recorded, run: enableExistingLaunchPrompts},
		// A workspace name is unique in its organization (#1461). The index cannot be declared on the
		// model, because AutoMigrate would create it before the duplicates have their new names.
		{name: stepWorkspaceNames, kind: recorded, run: renameDuplicateWorkspaces},
		{name: stepNameCancelLegacySyncs, kind: mandatory, run: func(db *gorm.DB) error {
			return ansible.CancelLegacySyncs(ctx, db)
		}},
		{name: stepNameRewriteSyncWarnings, kind: mandatory, run: func(db *gorm.DB) error {
			return ansible.RewriteStoredSyncWarnings(ctx, db)
		}},
		{name: "playbook_snapshot_assignments", kind: mandatory, run: func(db *gorm.DB) error {
			return ansible.InitializePlaybookSnapshotAssignments(ctx, db)
		}},
		{name: "ansible_jobs_playbook_id_nullable", kind: mandatory, run: relaxPlaybookID},
		{name: "hosted_pools", kind: mandatory, run: func(db *gorm.DB) error {
			n, err := models.EnsureHostedPools(db)
			if n > 0 {
				logger.Infof("Created the hosted pool of %d organization(s)", n)
			}
			return err
		}},
		{name: "email_uniqueness", kind: mandatory, run: ensureEmailUniqueness},
		{name: "organization_name_uniqueness", kind: bestEffort, run: ensureOrganizationNameUniqueness},
		{name: stepVariableSetsGlobal, kind: recorded, run: backfillVariableSetsGlobal},
		{name: stepProjectOwnedSets, kind: recorded, run: m.attachProjectOwnedSets},
		{name: stepRunTriggersFiredAt, kind: recorded, run: m.backfillRunTriggers},
		{name: "ansible_jobs_playbook_name", kind: mandatory, run: backfillJobPlaybookNames},
		{name: "run_statuses", kind: mandatory, run: func(db *gorm.DB) error {
			n, err := repository.NewRunRepository(db).MigrateRunStatuses()
			if n > 0 {
				logger.Infof("Migrated %d runs to their TFE run status", n)
			}
			return err
		}},
		{name: stepQueuedAt, kind: recorded, run: func(db *gorm.DB) error {
			return db.Exec(`UPDATE ansible_jobs SET queued_at = created_at WHERE queued_at IS NULL`).Error
		}},
		{name: stepNotificationMarkers, kind: recorded, run: m.backfillNotificationMarkers},
		{
			name: stepTemplateCredentialSets, kind: recorded, run: copyTemplateCredentials,
			when: func(db *gorm.DB) (bool, error) { return columnExists(db, "ansible_job_templates", "credential_id") },
		},
		{
			name: stepJobCredentialSets, kind: recorded, run: copyJobCredentials,
			when: func(db *gorm.DB) (bool, error) { return columnExists(db, "ansible_jobs", "credential_id") },
		},
		{
			name: stepSharedCredentials, kind: recorded,
			run: func(db *gorm.DB) error {
				widened, err := widenSharedCredentials(db)
				if err != nil {
					return err
				}
				m.afterCommit = append(m.afterCommit, func() {
					for _, line := range widened {
						logger.Infof("%s", line)
					}
				})
				return nil
			},
		},
		{name: stepCloudSourceOptions, kind: recorded, run: resetCloudSourceOptions},
		{name: stepCredentialDefaults, kind: recorded, run: clearCredentialDefaults},
		{name: stepHostDefaultPort, kind: recorded, run: clearHostDefaultPort},
		{name: stepOrphanedWorkItems, kind: recorded, run: deleteOrphanedWorkItems},
		{name: stepWorkspaceVCSBranch, kind: recorded, run: workspaceVCSDefaultBranch},
		{name: "ansible_configs_sealed", kind: mandatory, run: m.sealAnsibleConfigs},
		{name: "ansible_notification_config_sealed", kind: mandatory, run: m.sealNotificationConfigs},
		{name: "template_schedules", kind: bestEffort, run: consolidateTemplateSchedules},
		{name: "state_history", kind: bestEffort, run: m.materializeStateHistory},
		{name: stepResourceCount, kind: recorded, run: initializeResourceCounts},
		{name: "retired_columns", kind: bestEffort, run: func(db *gorm.DB) error {
			dropped, err := models.DropRetiredColumns(db)
			for _, col := range dropped {
				logger.Infof("Dropped retired column %s", col)
			}
			return err
		}},
		{name: "fk_delete_rules", kind: bestEffort, run: func(db *gorm.DB) error {
			applied, err := models.ReconcileFKDeleteRules(db)
			for _, r := range applied {
				logger.Infof("FK reconcile: %s.%s -> ON DELETE %s", r.Table, r.Constraint, r.Behavior)
			}
			return err
		}},
		// After every data step, so none of them waits for an index build. A missing index costs speed,
		// not correctness, so a build that could not finish is logged and tried again on the next start.
		{name: stepNameOnlineIndexes, kind: bestEffort, run: models.EnsureOnlineIndexes},
		// The audit integrity step (audit feature 1a, D4 Startup), last: on the first start it renames
		// an existing audit_logs to audit_logs_legacy and creates the protected trail; on every later
		// start it checks every audit object and repairs nothing. It runs on a connection of its own,
		// under its own lock and deadline, and its failure stops the migration before the version is
		// published.
		{name: stepNameAuditIntegrity, kind: mandatory, run: func(*gorm.DB) error {
			audit := models.AuditIntegrityOptions{RefuseLegacyRename: m.opts.RefuseAuditLegacyRename}
			if m.opts.TwoRole != nil {
				audit.Runtime = m.opts.TwoRole.Runtime
			}
			return models.MigrateAuditIntegrityWith(ctx, m.pool, audit)
		}},
	}
}

// StepNames lists the sequence's step names in order; the guards and the catalogue golden file use it.
func StepNames() []string {
	var names []string
	for _, s := range (&migration{}).sequence(context.Background()) {
		names = append(names, s.name)
	}
	return names
}

// RecordedStepNames lists the recorded steps' names in order.
func RecordedStepNames() []string {
	var names []string
	for _, s := range (&migration{}).sequence(context.Background()) {
		if s.kind == recorded {
			names = append(names, s.name)
		}
	}
	return names
}

// renameDuplicateWorkspaces makes workspace names unique in their organization and logs each rename,
// because a cloud trust or an automation that names a renamed workspace has to follow it.
func renameDuplicateWorkspaces(db *gorm.DB) error {
	renames, err := models.EnsureWorkspaceNamesInOrganization(db)
	if err != nil {
		return err
	}
	for _, r := range renames {
		logger.Warnf("Renamed workspace %s of organization %s, project %s, from %q to %q: another workspace of the organization has that name",
			r.WorkspaceID, r.OrganizationID, r.ProjectID, r.OldName, r.NewName)
	}
	return nil
}

func ensureEmailUniqueness(db *gorm.DB) error {
	// Account emails are unique case-insensitively unless existing account conflicts require the
	// case-sensitive index. Invitation placeholders can share addresses.
	conflicts, err := models.EnsureEmailUniqueness(db)
	if err != nil {
		return err
	}
	if len(conflicts) > 0 {
		logger.Warnf("users.email uniqueness stays case-sensitive: %d address(es) are held by more "+
			"than one account and need reconciling first: %s", len(conflicts), strings.Join(conflicts, ", "))
	}
	return nil
}

func ensureOrganizationNameUniqueness(db *gorm.DB) error {
	conflicts, err := models.EnsureOrganizationNameUniqueness(db)
	if err != nil {
		return err
	}
	if len(conflicts) > 0 {
		logger.Warnf("Organization names stay case-sensitive in the database: %d name(s) are held by more than one "+
			"organization in different case; rename all but one of each: %s", len(conflicts), strings.Join(conflicts, ", "))
	}
	return nil
}
