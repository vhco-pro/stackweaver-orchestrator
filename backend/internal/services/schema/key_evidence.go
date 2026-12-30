// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// keyEvidence is what the first start learns about its keys from the values that are already stored.
type keyEvidence struct {
	// proven is set once a held key opened a value of a kind that was always sealed. Accepted plaintext
	// never sets it.
	proven bool
	// unopened are values of kinds that MayPredateSealing. Alone they say nothing about the keys.
	unopened []unopenedValue
}

// unopenedValue names a stored value without its content. table and id lead to its organization.
type unopenedValue struct{ location, table, key, id string }

// add keeps a value that stayed closed. The oldest and the newest sample can be the same one.
func (e *keyEvidence) add(value unopenedValue) {
	if !slices.Contains(e.unopened, value) {
		e.unopened = append(e.unopened, value)
	}
}

// conclude refuses the start when values stayed closed and nothing else proves the keys. Otherwise it
// names each of them in the log, because the keys do not protect it.
func (e *keyEvidence) conclude(ctx context.Context, db *gorm.DB) error {
	if len(e.unopened) == 0 {
		return nil
	}
	if !e.proven {
		return repository.EncryptionKeyRefusal(e.unopened[0].location)
	}
	owners, err := ReadOwners(ctx, db)
	if err != nil {
		return err
	}
	for _, value := range e.unopened {
		logger.Warnf("No configured encryption key opens the stored value %s (%s). Other stored values prove the configured keys, so the start goes on. If an earlier key sealed this value, add that key to ENCRYPTION_KEY_PREVIOUS. Otherwise replace or delete the value. This start checked a sample. keys status opens every notification URL and Ansible configuration, and with --plan-outputs every plan output. keys forget without a confirmation changes nothing and names every value and stored object that no held key opens.",
			value.location, owners.Organization(ctx, value.table, value.key, value.id))
	}
	return nil
}

// Owners finds the organization a row belongs to, in a database of any schema version.
type Owners struct {
	db      *gorm.DB
	columns map[string]map[string]bool
}

// ReadOwners reads which columns the database has.
func ReadOwners(ctx context.Context, db *gorm.DB) (*Owners, error) {
	var rows []struct{ TableName, ColumnName string }
	if err := db.WithContext(ctx).Raw(`SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema()
		AND column_name IN ('organization_id', 'project_id', 'workspace_id', 'team_id')`).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("reading the catalogue of owners: the database query failed")
	}
	columns := make(map[string]map[string]bool)
	for _, row := range rows {
		if columns[row.TableName] == nil {
			columns[row.TableName] = make(map[string]bool)
		}
		columns[row.TableName][row.ColumnName] = true
	}
	return &Owners{db, columns}, nil
}

// Organization names the organization that owns the row of table whose key column holds id.
func (o *Owners) Organization(ctx context.Context, table, key, id string) string {
	const unknown = "organization unknown"
	var ways []string
	if o.columns[table]["organization_id"] {
		ways = append(ways, "r.organization_id::text")
	}
	if o.columns[table]["project_id"] && o.columns["projects"]["organization_id"] {
		ways = append(ways, "(SELECT p.organization_id::text FROM projects p WHERE p.id = r.project_id)")
	}
	if o.columns[table]["workspace_id"] && o.columns["workspaces"]["project_id"] && o.columns["projects"]["organization_id"] {
		ways = append(ways, "(SELECT p.organization_id::text FROM workspaces w JOIN projects p ON p.id = w.project_id WHERE w.id = r.workspace_id)")
	}
	if o.columns[table]["team_id"] && o.columns["teams"]["organization_id"] {
		ways = append(ways, "(SELECT t.organization_id::text FROM teams t WHERE t.id = r.team_id)")
	}
	if len(ways) == 0 {
		return unknown
	}
	var organization *string
	if err := o.db.WithContext(ctx).Raw(fmt.Sprintf("SELECT COALESCE(%s) FROM %q AS r WHERE r.%q::text = ?", strings.Join(ways, ", "), table, key), id).
		Scan(&organization).Error; err != nil || organization == nil {
		return unknown
	}
	return "organization " + *organization
}
