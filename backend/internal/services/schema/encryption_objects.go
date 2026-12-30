// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// configurationArchives is the registry kind of the configuration uploads.
const configurationArchives = "configuration archives"

type objectSample struct {
	key string
	at  time.Time
}

type objectRange struct {
	oldest, newest objectSample
}

func (r objectRange) add(sample objectSample) objectRange {
	if r.oldest.key == "" || sample.at.Before(r.oldest.at) || sample.at.Equal(r.oldest.at) && sample.key < r.oldest.key {
		r.oldest = sample
	}
	if r.newest.key == "" || sample.at.After(r.newest.at) || sample.at.Equal(r.newest.at) && sample.key > r.newest.key {
		r.newest = sample
	}
	return r
}

// openS3FromEnv opens the S3 store of the environment, the only backend this package knows.
func openS3FromEnv(ctx context.Context) (storage.Client, error) {
	cfg := storage.ConfigFromEnv()
	if cfg.Backend != "s3" {
		return nil, fmt.Errorf("opening the object store: unsupported backend")
	}
	cfg.S3.RequireExistingBucket = true
	return storage.NewClient(ctx, cfg)
}

func (m *migration) checkObjectKeySamples(ctx context.Context, catalogue map[string]map[string]bool, ring *crypto.Keyring, evidence *keyEvidence) error {
	var store storage.Client
	getStore := func() (storage.Client, error) {
		if store != nil {
			return store, nil
		}
		open := m.opts.OpenObjectStore
		if open == nil {
			open = openS3FromEnv
		}
		client, err := open(ctx)
		if err != nil {
			return nil, err
		}
		store = client
		return store, nil
	}

	// Rows that explicitly name an object must still be readable even if
	// that object is missing from a listing. Optional and staged objects
	// have to be discovered from their storage keys.
	for _, entry := range crypto.SealedObjects() {
		referenced, err := m.requiredObjectSamples(entry.Kind, catalogue)
		if err != nil {
			return repository.EncryptionKeyRefusal(entry.Kind)
		}
		if err := proveObjectRange(ctx, getStore, ring, entry.Kind, referenced, evidence); err != nil {
			return err
		}
		if entry.Kind == "configuration captures" && catalogue["preparations"]["source_archive_key"] {
			// A preparation's source is already stored while its version is still fetching.
			q := m.conn.Model(&models.Preparation{}).Select("id", "source_archive_key", "created_at").
				Where("source_archive_key <> ''")
			sources, err := boundObjectRange(q, func(row models.Preparation, _ bool) objectSample {
				return objectSample{row.SourceArchiveKey, row.CreatedAt}
			})
			if err != nil {
				return repository.EncryptionKeyRefusal(entry.Kind)
			}
			if err := proveObjectRange(ctx, getStore, ring, entry.Kind, sources, evidence); err != nil {
				return err
			}
		}
	}
	listed := make(map[string]objectRange)
	for _, entry := range crypto.SealedObjects() {
		prefix := optionalObjectPrefix(entry.Kind)
		if prefix == "" {
			continue
		}
		hasRows, err := m.hasEvidenceRows(entry.Kind, entry.Tables, catalogue)
		if err != nil {
			return repository.EncryptionKeyRefusal(entry.Kind)
		}
		if !hasRows {
			continue
		}
		if _, listedPrefix := listed[prefix]; !listedPrefix {
			client, err := getStore()
			if err != nil {
				return repository.EncryptionEvidenceUnread(entry.Kind)
			}
			listed[prefix] = objectRange{}
			// Only the oldest and the newest object of each kind are kept, however many there are.
			if err := client.ListPages(ctx, prefix, func(page []storage.ObjectInfo) error {
				for _, object := range page {
					if kind := SealedObjectKind(object.Key); kind != "" {
						listed[kind] = listed[kind].add(objectSample{object.Key, object.LastModified})
					}
				}
				return nil
			}); err != nil {
				return repository.EncryptionEvidenceUnread(entry.Kind)
			}
		}
		if err := proveObjectRange(ctx, getStore, ring, entry.Kind, listed[entry.Kind], evidence); err != nil {
			return err
		}
	}
	return nil
}

func proveObjectRange(ctx context.Context, getStore func() (storage.Client, error), ring *crypto.Keyring, kind string, samples objectRange, evidence *keyEvidence) error {
	if samples.oldest.key == "" {
		return nil
	}
	store, err := getStore()
	if err != nil {
		return repository.EncryptionEvidenceUnread(kind)
	}
	for i, sample := range []objectSample{samples.oldest, samples.newest} {
		if i == 1 && sample.key == samples.oldest.key {
			continue
		}
		opens, sealed, err := openStoredObject(ctx, store, ring, kind, sample.key)
		switch {
		case err != nil:
			return repository.EncryptionEvidenceUnread(kind + " " + sample.key)
		case opens:
			evidence.proven = evidence.proven || sealed
		case kind == configurationArchives:
			// An archive from before archives were sealed can look like ciphertext.
			id := strings.Split(sample.key, "/")[1]
			evidence.add(unopenedValue{kind + " " + sample.key, "configuration_versions", "id", id})
		default:
			return repository.EncryptionKeyRefusal(kind + " " + sample.key)
		}
	}
	return nil
}

// SealedObjectOpens reports whether a held key opens the object, or whether it is in the form its
// kind had before encryption at rest. It reads the whole object in a fixed amount of memory. An error
// means that the object could not be read, which says nothing about the keys.
func SealedObjectOpens(ctx context.Context, store storage.Client, ring *crypto.Keyring, kind, key string) (bool, error) {
	opens, _, err := openStoredObject(ctx, store, ring, kind, key)
	return opens, err
}

// openStoredObject is SealedObjectOpens that also reports whether the object proves a held key. An
// object of a kind whose readers accept unsealed data never does.
func openStoredObject(ctx context.Context, store storage.Client, ring *crypto.Keyring, kind, key string) (opens, sealed bool, err error) {
	limit, allowUnsealed := SealedObjectLimit(kind)
	body, err := store.GetStream(ctx, key)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = body.Close() }()
	stored := int64(-1)
	if sized, ok := body.(interface{ Size() int64 }); ok {
		stored = sized.Size()
	}
	err = ring.VerifyBinaryAtRest(body, stored, limit, allowUnsealed)
	if err == nil {
		return true, !allowUnsealed, nil
	}
	if errors.Is(err, crypto.ErrObjectUnread) {
		return false, false, err
	}
	if kind != "legacy state" {
		return false, false, nil
	}
	opens, err = plainJSONObject(ctx, store, key, limit)
	return opens, false, err
}

// plainJSONObject recognises a state stored before encryption at rest. It reads the document piece by
// piece, since a state can be as large as the process's memory. Early releases also stored a document
// that is exactly null, which the state reader accepts.
func plainJSONObject(ctx context.Context, store storage.Client, key string, limit int) (bool, error) {
	body, err := store.GetStream(ctx, key)
	if err != nil {
		return false, err
	}
	defer func() { _ = body.Close() }()
	bounded := &io.LimitedReader{R: body, N: int64(limit) + 1}
	decoder := json.NewDecoder(bounded)
	first, err := decoder.Token()
	if err != nil || first != nil && first != json.Delim('{') {
		return false, nil
	}
	depth := 0
	if first != nil {
		depth = 1
	}
	for depth > 0 {
		token, err := decoder.Token()
		if err != nil {
			return false, nil
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	_, err = decoder.Token()
	return err == io.EOF && bounded.N > 0, nil
}

// SealedObjectLimit returns the largest plaintext of a kind's objects, and whether its readers accept
// a binary stored before encryption at rest.
func SealedObjectLimit(kind string) (int, bool) {
	switch kind {
	case "legacy state":
		return models.MaxStateUploadBytes, false
	case "published state":
		profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationLarge}
		return int(profile.DecodedLimit()), false
	case "kept state parts":
		return models.KeptStatePartBytes, false
	case configurationArchives:
		return settings.MaxConfigurationUploadBytes, true
	case "configuration captures":
		return runnercontract.MaxSnapshotBytes, true
	case "playbook captures", "fixed playbook snapshots":
		return runnercontract.MaxPlaybookSnapshotBytes, true
	case "fixed saved plans":
		return models.MaxPlanFileBytes, true
	case "bound saved plans":
		return models.MaxPlanFileBytes, false
	case "plan module archives":
		return models.MaxPlanModulesBytes, false
	case "private plan JSON":
		return models.MaxPrivatePlanJSONBytes, false
	case "private apply diagnostics":
		return runnercontract.MaxPrivateDiagnosticReportBytes, false
	default:
		return 0, false
	}
}

func (m *migration) hasEvidenceRows(kind string, tables []string, catalogue map[string]map[string]bool) (bool, error) {
	for _, table := range tables {
		if catalogue[table] == nil {
			continue
		}
		var exists bool
		query := fmt.Sprintf("SELECT 1 FROM %q", table)
		switch {
		case kind == "fixed playbook snapshots":
			// A local playbook's upload is content.tar.gz, which is not sealed.
			if !catalogue[table]["vcs_connection_id"] {
				continue
			}
			query += " WHERE vcs_connection_id IS NOT NULL"
		case (kind == "legacy state" || kind == "published state") && table == "state_versions":
			// Finalized versions are checked by their database bindings.
			continue
		case table == "state_object_disposals":
			query += " WHERE disposed_at IS NULL"
		case table == "state_publications":
			query += " WHERE finalized_at IS NULL"
		}
		err := m.conn.Raw("SELECT EXISTS (" + query + ")").Scan(&exists).Error
		if err != nil || exists {
			return exists, err
		}
	}
	return false, nil
}

// boundObjectRange samples the rows that promise an object exists. Callers use
// explicit selections when the full model contains other encrypted values.
func boundObjectRange[T any](db *gorm.DB, key func(T, bool) objectSample) (objectRange, error) {
	var result objectRange
	for _, order := range []string{"created_at ASC, id ASC", "created_at DESC, id DESC"} {
		var rows []T
		if err := db.Session(&gorm.Session{}).Order(order).Limit(1).Find(&rows).Error; err != nil {
			return result, err
		}
		for _, row := range rows {
			result = result.add(key(row, strings.HasSuffix(order, "DESC")))
		}
	}
	return result, nil
}

// showcaseRuns identifies the history demoseed writes without dispatching
// work. It records a dispatch and a start at creation without a runner or
// an attempt, and creates the run's configuration exactly 20 seconds earlier.
// Those server-owned fields also identify older showcase data after org edits.
func (m *migration) showcaseRuns(catalogue map[string]map[string]bool) *gorm.DB {
	for table, columns := range map[string][]string{
		"runs":                   {"id", "workspace_id", "configuration_version_id", "created_at", "started_at", "dispatched_at", "completed_at", "runner_id", "attempt"},
		"configuration_versions": {"id", "workspace_id", "source", "created_at"},
	} {
		for _, column := range columns {
			if !catalogue[table][column] {
				return nil
			}
		}
	}
	return m.conn.Table("runs AS demo_run").Select("1").
		Joins("JOIN configuration_versions AS demo_config ON demo_config.id = demo_run.configuration_version_id AND demo_config.workspace_id = demo_run.workspace_id").
		Where("demo_run.runner_id IS NULL AND demo_run.attempt = 0 AND demo_run.started_at = demo_run.created_at AND demo_run.dispatched_at = demo_run.created_at").
		Where("demo_config.source = 'tfe-vcs' AND demo_config.created_at = demo_run.created_at - INTERVAL '20 seconds'")
}

func (m *migration) requiredObjectSamples(kind string, catalogue map[string]map[string]bool) (objectRange, error) {
	var result objectRange
	switch kind {
	case "legacy state", "published state":
		if columns := catalogue["state_versions"]; columns != nil {
			q := m.conn.Model(&models.StateVersion{})
			if columns["status"] {
				q = q.Where("status = 'finalized'")
			}
			if columns["publication_id"] && kind == "legacy state" {
				q = q.Where("publication_id IS NULL")
			} else if kind == "published state" {
				if !columns["publication_id"] {
					break
				}
				q = q.Where("publication_id IS NOT NULL")
			}
			if kind == "legacy state" && columns["run_id"] && columns["size"] && columns["md5"] {
				if demo := m.showcaseRuns(catalogue); demo != nil {
					q = q.Where(`COALESCE(size, 0) <> 0 OR COALESCE(md5, '') <> '' OR NOT EXISTS (?)`,
						demo.Where("demo_run.id = state_versions.run_id AND demo_run.workspace_id = state_versions.workspace_id AND demo_run.completed_at = state_versions.created_at"))
				}
			}
			samples, err := boundObjectRange(q, func(row models.StateVersion, _ bool) objectSample {
				return objectSample{row.ObjectKey(), row.CreatedAt}
			})
			if err != nil {
				return result, err
			}
			result = samples
		}
	case "fixed playbook snapshots":
		if columns := catalogue["ansible_playbooks"]; columns["cached_at"] {
			q := m.conn.Model(&models.AnsiblePlaybook{}).Where("cached_at IS NOT NULL")
			if columns["published_snapshot_id"] {
				q = q.Where("published_snapshot_id IS NULL")
			}
			return boundObjectRange(q, func(row models.AnsiblePlaybook, _ bool) objectSample {
				return objectSample{ansible.PlaybookSnapshotKey(row.ID), row.CreatedAt}
			})
		}
	case "kept state parts":
		if catalogue["kept_states"] != nil {
			q := m.conn.Model(&models.KeptState{}).Where("status = ? AND parts > 0", models.KeptStateKept)
			return boundObjectRange(q, func(row models.KeptState, newest bool) objectSample {
				part := 0
				if newest {
					part = row.Parts - 1
				}
				return objectSample{models.KeptStatePartKey(row.WorkspaceID, row.ID, part), row.CreatedAt}
			})
		}
	case configurationArchives, "configuration captures":
		if columns := catalogue["configuration_versions"]; columns != nil {
			q := m.conn.Model(&models.ConfigurationVersion{}).Where("status = ?", models.ConfigurationVersionStatusUploaded)
			if kind == "configuration captures" {
				if !columns["archive_key"] {
					break
				}
				q = q.Where("archive_key <> ''")
			} else {
				if columns["archive_key"] {
					q = q.Where("COALESCE(archive_key, '') = ''")
				}
				if demo := m.showcaseRuns(catalogue); demo != nil {
					q = q.Where("NOT EXISTS (?)", demo.Where("demo_config.id = configuration_versions.id"))
				}
			}
			return boundObjectRange(q, func(row models.ConfigurationVersion, _ bool) objectSample {
				return objectSample{row.TarballKey(), row.CreatedAt}
			})
		}
	case "playbook captures":
		if catalogue["playbook_snapshot_uploads"] != nil {
			q := m.conn.Model(&models.PlaybookSnapshotUpload{}).Where("stored_at IS NOT NULL AND cleanup_checked_at IS NULL")
			return boundObjectRange(q, func(row models.PlaybookSnapshotUpload, _ bool) objectSample {
				return objectSample{ansible.PlaybookCaptureKey(row.PlaybookID, row.ID), row.CreatedAt}
			})
		}
	case "bound saved plans":
		if catalogue["runner_plan_artifacts"] != nil {
			q := m.conn.Model(&models.RunnerPlanArtifact{})
			return boundObjectRange(q, func(row models.RunnerPlanArtifact, _ bool) objectSample {
				return objectSample{row.ObjectKey(), row.CreatedAt}
			})
		}
	case "plan module archives":
		if catalogue["runner_plan_artifacts"]["modules_digest"] {
			q := m.conn.Model(&models.RunnerPlanArtifact{}).Where("modules_digest IS NOT NULL")
			return boundObjectRange(q, func(row models.RunnerPlanArtifact, _ bool) objectSample {
				return objectSample{models.PlanModulesObjectKey(row.RunID, row.Attempt, hex.EncodeToString(row.ModulesDigest)), row.CreatedAt}
			})
		}
	case "private plan JSON":
		if catalogue["runs"]["plan_json_digest"] {
			type plan struct {
				ID, PlanJSONDigest string
				CreatedAt          time.Time
			}
			q := m.conn.Table("runs").Select("id, plan_json_digest, created_at").Where("plan_json_digest <> ''")
			return boundObjectRange(q, func(row plan, _ bool) objectSample {
				return objectSample{models.RunPrivatePlanJSONKey(row.ID, row.PlanJSONDigest), row.CreatedAt}
			})
		}
	case "fixed saved plans", "private apply diagnostics":
		// The rows have no durable binding to these object keys.
	default:
		return result, fmt.Errorf("sampling an unclassified object kind")
	}
	return result, nil
}

func optionalObjectPrefix(kind string) string {
	switch kind {
	case "fixed saved plans", "bound saved plans", "plan module archives", "private plan JSON", "private apply diagnostics":
		return "runs/"
	case "fixed playbook snapshots", "playbook captures":
		return "playbooks/"
	case configurationArchives, "configuration captures":
		return "configuration-versions/"
	case "legacy state", "published state", "kept state parts":
		return "workspaces/"
	default:
		return ""
	}
}

// SealedObjectKind names the registry kind of a stored object by its key, or nothing for an object that
// is not sealed.
func SealedObjectKind(key string) string {
	parts := strings.Split(key, "/")
	switch {
	case len(parts) == 3 && parts[0] == "runs" && parts[2] == "plan.out":
		return "fixed saved plans"
	case len(parts) == 5 && parts[0] == "runs" && parts[2] == "plans" && parts[4] == "plan.out":
		if _, err := uuid.Parse(parts[3]); err == nil {
			return "bound saved plans"
		}
	case len(parts) == 6 && parts[0] == "runs" && parts[2] == "plans" && parts[3] == "modules" && strings.HasSuffix(parts[5], ".tar"):
		return "plan module archives"
	case len(parts) == 4 && parts[0] == "runs" && parts[2] == "private-plan" && strings.HasSuffix(parts[3], ".json"):
		return "private plan JSON"
	case len(parts) == 5 && parts[0] == "runs" && parts[2] == "private-diagnostics" && parts[3] == "apply":
		return "private apply diagnostics"
	case len(parts) == 3 && parts[0] == "playbooks" && parts[2] == "snapshot.tar.gz":
		return "fixed playbook snapshots"
	case len(parts) == 5 && parts[0] == "playbooks" && parts[2] == "captures" && parts[4] == "snapshot.tar.gz":
		return "playbook captures"
	case len(parts) == 5 && parts[0] == "configuration-versions" && parts[2] == "captures" && parts[4] == "config.tar.gz":
		return "configuration captures"
	case len(parts) == 3 && parts[0] == "configuration-versions" && parts[2] == "config.tar.gz":
		return configurationArchives
	case len(parts) == 4 && parts[0] == "workspaces" && parts[2] == "state" && strings.HasSuffix(parts[3], ".json"):
		return "legacy state"
	case len(parts) == 5 && parts[0] == "workspaces" && parts[2] == "state" && parts[3] == "objects" && strings.HasSuffix(parts[4], ".json"):
		return "published state"
	case len(parts) == 6 && parts[0] == "workspaces" && parts[2] == "state" && parts[3] == "kept":
		return "kept state parts"
	}
	return ""
}

// UnsealedObject reports whether key belongs to data that is stored in the clear beside the sealed
// kinds: run logs, the tail and the dropped byte count that the log cap keeps beside a log, and the
// uploaded content of a local playbook.
func UnsealedObject(key string) bool {
	parts := strings.Split(key, "/")
	return len(parts) == 4 && parts[0] == "runs" && parts[2] == "logs" &&
		(strings.HasSuffix(parts[3], ".log") || strings.HasSuffix(parts[3], ".log.tail") || strings.HasSuffix(parts[3], ".log.dropped")) ||
		len(parts) == 3 && parts[0] == "playbooks" && parts[2] == "content.tar.gz"
}
