// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// sourceBefore is one stored source configuration. The plugin configuration a sync generated from it
// before the address and grouping options took effect is testdata/inventory_source_before/<name>.yml.
// Those files are the reference the upgrade is held to: never regenerate them from a later generator.
type sourceBefore struct {
	name   string
	typ    models.InventorySourceType
	config string
}

var sourcesBefore = []sourceBefore{
	{"aws_empty", models.InventorySourceTypeAWS, `{}`},
	{"aws_groups", models.InventorySourceTypeAWS, `{"regions": ["eu-west-1"], "group_by_region": true, "group_by_availability_zone": true, "group_by_tags": ["Environment", "Environment"]}`},
	{"aws_hostname", models.InventorySourceTypeAWS, `{"hostname_variable": "tag:Name", "group_by_instance_type": true}`},
	{"azure_empty", models.InventorySourceTypeAzure, `{"auth_method": "managed_identity"}`},
	{"azure_groups", models.InventorySourceTypeAzure, `{"auth_method": "managed_identity", "group_by_location": true, "group_by_tags": ["Environment"]}`},
	{"azure_expression", models.InventorySourceTypeAzure, `{"auth_method": "managed_identity", "hostname_variable": "public_ipv4_address[0]"}`},
	{"gcp_empty", models.InventorySourceTypeGCP, `{"projects": ["example-prod"]}`},
	{"gcp_groups", models.InventorySourceTypeGCP, `{"projects": ["example-prod"], "group_by_zone": true, "group_by_network": true}`},
	{"gcp_labels", models.InventorySourceTypeGCP, `{"projects": ["example-prod"], "group_by_labels": ["env"], "hostname_variable": "private_ip"}`},
}

// file is the recorded plugin configuration.
func (b sourceBefore) file() string {
	return filepath.Join("testdata", "inventory_source_before", b.name+".yml")
}

// seedSources inserts a source of configuration b for every stored combination of the options, with
// raw SQL on the previous release's schema.
func seedSources(t *testing.T, db *gorm.DB, w *world, b sourceBefore) {
	t.Helper()
	mustExec(t, db, `INSERT INTO ansible_inventory_sources
			(id, inventory_id, name, type, config, update_on_launch, enabled, hostname_var,
			 group_by_region, group_by_availability_zone, group_by_instance_id, group_by_tag, instance_filters)
		SELECT uuid_generate_v4(), ?, ?, ?, ?::jsonb, true, true, address, region, zone, instance, tag, '[{"name":"tag:Role"}]'
		FROM unnest(ARRAY['public_ip', 'private_ip', 'name', 'dns_name', 'anything', '', NULL]) address,
			unnest(ARRAY[true, false]) region, unnest(ARRAY[true, false]) zone, unnest(ARRAY[true, false]) instance,
			unnest(ARRAY['Environment', '', NULL]) tag`, w.inventory, b.name, string(b.typ), b.config)
}

// pluginConfig is the plugin configuration a sync of the source generates now.
func pluginConfig(t *testing.T, db *gorm.DB, source *models.AnsibleInventorySource) string {
	t.Helper()
	service := ansible.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(db),
		repository.NewAnsibleInventoryRepository(db), repository.NewAnsibleCredentialRepository(db), nil)
	cmd, err := service.SourceSyncCommand(t.Context(), source, ansible.SyncIdentity{Timeout: time.Hour})
	if err != nil {
		t.Fatalf("building the sync of %s: %v", source.Name, err)
	}
	if len(cmd.Files) != 1 {
		t.Fatalf("the sync of %s writes %d files, want the plugin configuration alone", source.Name, len(cmd.Files))
	}
	for _, content := range cmd.Files {
		return content
	}
	return ""
}

func storedSources(t *testing.T, db *gorm.DB, name string) []models.AnsibleInventorySource {
	t.Helper()
	var sources []models.AnsibleInventorySource
	if err := db.Where("name = ?", name).Find(&sources).Error; err != nil {
		t.Fatal(err)
	}
	if len(sources) == 0 {
		t.Fatalf("no source %s is stored", name)
	}
	return sources
}

// TestUpgradeKeepsGeneratedInventorySources: a source of the previous release generates the same
// plugin configuration byte for byte after the upgrade, whatever its options and its config held. The
// code that stores a sync's result is the same, so its hosts, addresses, groups and variables are too.
func TestUpgradeKeepsGeneratedInventorySources(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	for _, b := range sourcesBefore {
		seedSources(t, db, w, b)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, b := range sourcesBefore {
		t.Run(b.name, func(t *testing.T) {
			want, err := os.ReadFile(b.file())
			if err != nil {
				t.Fatal(err)
			}
			sources := storedSources(t, db, b.name)
			if len(sources) != 7*2*2*2*3 {
				t.Fatalf("%d sources stored, want every combination", len(sources))
			}
			for i := range sources {
				s := &sources[i]
				if got := pluginConfig(t, db, s); got != string(want) {
					t.Fatalf("hostname_var %q, region %t, zone %t, instance %t, tag %q generates\n%s--- before the upgrade ---\n%s",
						s.HostnameVar, s.GroupByRegion, s.GroupByAvailabilityZone, s.GroupByInstanceID, s.GroupByTag, got, want)
				}
			}
		})
	}
}

// sourceOptions is what a stored source holds in the columns the upgrade step writes.
type sourceOptions struct {
	HostnameVar             string
	GroupByRegion           bool
	GroupByAvailabilityZone bool
	GroupByInstanceID       bool
	GroupByTag              string
	InstanceFilters         string
	Config                  string
}

func optionsOf(t *testing.T, db *gorm.DB, name string) sourceOptions {
	t.Helper()
	return scalar[sourceOptions](t, db, `SELECT hostname_var, group_by_region, group_by_availability_zone, group_by_instance_id,
		group_by_tag, instance_filters, config::text AS config FROM ansible_inventory_sources WHERE name = ?`, name)
}

// seedOptionSources stores one source per type on the previous release's schema, each named after its
// type and holding the same options.
func seedOptionSources(t *testing.T, db *gorm.DB) sourceOptions {
	t.Helper()
	w := seedWorld(t, db)
	for _, typ := range []string{"aws", "azure", "gcp", "vmware"} {
		mustExec(t, db, `INSERT INTO ansible_inventory_sources
				(id, inventory_id, name, type, config, update_on_launch, enabled, hostname_var,
				 group_by_region, group_by_availability_zone, group_by_instance_id, group_by_tag, instance_filters)
			VALUES (uuid_generate_v4(), ?, ?, ?, '{"hostname_variable": "name"}', true, true, 'private_ip', true, true, true, 'Environment', '[]')`,
			w.inventory, typ, typ)
	}
	return sourceOptions{"private_ip", true, true, true, "Environment", "[]", `{"hostname_variable": "name"}`}
}

// resetOptions is what the step leaves on a cloud source that held stored: the behaviour it had.
func resetOptions(stored sourceOptions) sourceOptions {
	return sourceOptions{HostnameVar: "auto", InstanceFilters: stored.InstanceFilters, Config: stored.Config}
}

// TestUpgradeResetsInventorySourceOptionsOnce: the first start stores today's behaviour on the cloud
// sources and leaves VMware alone, and an option set afterwards survives every later start.
func TestUpgradeResetsInventorySourceOptionsOnce(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	stored := seedOptionSources(t, db)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"aws", "azure", "gcp"} {
		if got := optionsOf(t, db, typ); got != resetOptions(stored) {
			t.Errorf("%s source after the upgrade = %+v, want %+v", typ, got, resetOptions(stored))
		}
	}
	if got := optionsOf(t, db, "vmware"); got != stored {
		t.Errorf("vmware source after the upgrade = %+v, want it unchanged: %+v", got, stored)
	}

	mustExec(t, db, `UPDATE ansible_inventory_sources SET hostname_var = 'public_ip', group_by_region = true, group_by_tag = 'Role' WHERE name = 'aws'`)
	edited := optionsOf(t, db, "aws")
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := optionsOf(t, db, "aws"); got != edited {
		t.Errorf("aws source after a second start = %+v, want the edit %+v", got, edited)
	}
}

// TestFailedInventorySourceStepIsCompletedByTheNextStart: a step that fails after its write leaves
// the sources and the ledger as they were and the previous release refused, and the next start
// completes it.
func TestFailedInventorySourceStepIsCompletedByTheNextStart(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	stored := seedOptionSources(t, db)

	broken := errors.New("injected failure")
	err := Migrate(t.Context(), db, Options{hook: func(point string) error {
		if point == "in:"+stepCloudSourceOptions {
			return broken
		}
		return nil
	}})
	if !errors.Is(err, broken) {
		t.Fatalf("Migrate = %v, want the injected failure", err)
	}
	for _, typ := range []string{"aws", "azure", "gcp", "vmware"} {
		if got := optionsOf(t, db, typ); got != stored {
			t.Errorf("%s source after the failed step = %+v, want it unchanged: %+v", typ, got, stored)
		}
	}
	if ledger(t, db)[stepCloudSourceOptions] {
		t.Error("the failed step is recorded")
	}
	published, inProgress, err := RecordedVersion(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckVersion(baseVersion-1, published, inProgress); err == nil {
		t.Errorf("the previous release may start on published version %d, in progress %d", published, inProgress)
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := optionsOf(t, db, "aws"); got != resetOptions(stored) {
		t.Errorf("aws source after the next start = %+v, want %+v", got, resetOptions(stored))
	}
}
