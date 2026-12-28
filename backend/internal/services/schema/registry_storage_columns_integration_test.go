// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestRegistryStorageColumnsMigrate(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)

	org, module, moduleVersion := uuid.New(), uuid.New(), uuid.New()
	provider, providerVersion, platform := uuid.New(), uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO organizations (id, name, ansible_job_retention_days, cost_estimation_enabled)
		VALUES (?, 'registry-upgrade', 30, false)`, org)
	mustExec(t, db, `INSERT INTO modules (id, organization_id, name, provider, auto_publish_tags)
		VALUES (?, ?, 'network', 'local', false)`, module, org)
	mustExec(t, db, `INSERT INTO module_versions (id, module_id, version, tarball_path, tarball_size)
		VALUES (?, ?, '1.0.0', 'modules/registry-upgrade/network.tar.gz', 31)`, moduleVersion, module)
	mustExec(t, db, `INSERT INTO providers (id, organization_id, name, namespace)
		VALUES (?, ?, 'local', 'registry-upgrade')`, provider, org)
	mustExec(t, db, `INSERT INTO provider_versions (id, provider_id, version, shasums_path, shasums_sig_path)
		VALUES (?, ?, '1.0.0', 'providers/registry-upgrade/SHA256SUMS', 'providers/registry-upgrade/SHA256SUMS.sig')`, providerVersion, provider)
	mustExec(t, db, `INSERT INTO provider_platforms (id, provider_version_id, os, arch, filename, shasum, binary_path, binary_size)
		VALUES (?, ?, 'linux', 'amd64', 'local.zip', 'checksum', 'providers/registry-upgrade/local.zip', 41)`, platform, providerVersion)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the published registry versions: %v", err)
	}

	for _, column := range []struct {
		table, name, want string
	}{
		{"organizations", "registry_storage_limit", "bigint|NO|0"},
		{"provider_versions", "checksums_size", "bigint|NO|0"},
		{"object_disposals", "organization_id", "uuid|YES|"},
		{"object_disposals", "size_bytes", "bigint|NO|0"},
	} {
		got := scalar[string](t, db, `SELECT data_type || '|' || is_nullable || '|' || COALESCE(column_default, '')
			FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, column.table, column.name)
		if got != column.want {
			t.Errorf("%s.%s = %q, want %q", column.table, column.name, got, column.want)
		}
	}
	if t.Failed() {
		return
	}
	if got := scalar[int64](t, db, `SELECT tarball_size FROM module_versions WHERE id = ? AND module_id = ? AND version = '1.0.0'`, moduleVersion, module); got != 31 {
		t.Errorf("existing module archive has %d bytes, want 31", got)
	}
	if got := scalar[int64](t, db, `SELECT binary_size FROM provider_platforms WHERE id = ? AND provider_version_id = ?`, platform, providerVersion); got != 41 {
		t.Errorf("existing provider binary has %d bytes, want 41", got)
	}
	if got := scalar[int64](t, db, `SELECT checksums_size FROM provider_versions WHERE id = ? AND provider_id = ? AND version = '1.0.0'`, providerVersion, provider); got != 0 {
		t.Errorf("existing provider checksums have %d bytes, want 0", got)
	}
	usage, err := repository.NewRegistryStorageRepository(db).Usage(t.Context(), org)
	if err != nil || usage.PublishedBytes != 72 || usage.RemovingBytes != 0 {
		t.Fatalf("migrated registry usage = %+v, %v, want 72 published bytes", usage, err)
	}
}
