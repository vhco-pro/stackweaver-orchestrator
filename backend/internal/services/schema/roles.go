// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"
)

// TwoRole is a migration on a login of its own, beside the one the API serves with.
type TwoRole struct {
	// MigrationLogin is the configured login the handle given to Migrate signs in as.
	MigrationLogin string
	// Runtime is a pool of the login the API serves with, on the same database.
	Runtime *gorm.DB
}

// MigrationPreflightSearchPath is the initial search path of the two-role migration pool.
// The pinned session can use public only after the preflight succeeds.
const MigrationPreflightSearchPath = "pg_catalog, pg_temp"

// errNotMigrationLogin is why checkMigrationLogin refuses.
var errNotMigrationLogin = errors.New("two-role protection: the migration connection cannot be trusted")

func checkMigrationSearchPath(conn *gorm.DB) error {
	// SHOW does not resolve any names against the search path it reads.
	var path string
	if err := conn.Raw("SHOW search_path").Scan(&path).Error; err != nil {
		return fmt.Errorf("reading the migration search path: %w", err)
	}
	if strings.ReplaceAll(path, " ", "") != strings.ReplaceAll(MigrationPreflightSearchPath, " ", "") {
		return fmt.Errorf("%w: its search path is %q, want %q", errNotMigrationLogin, path, MigrationPreflightSearchPath)
	}
	return nil
}

// checkMigrationLogin refuses, before the migration runs a statement of its own, a connection that is not
// the configured login running as itself and owning the database, and a search path in which someone else
// could create, or still owns objects or an extension.
func checkMigrationLogin(conn *gorm.DB, login string) error {
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", errNotMigrationLogin, fmt.Sprintf(format, a...))
	}
	var is struct{ Login, Effective, Owner, SchemaOwner, Extension string }
	if err := conn.Raw(`SELECT session_user::text AS login, current_user::text AS effective,
		(SELECT pg_get_userbyid(datdba)::text FROM pg_database WHERE datname = current_database()) AS owner,
		coalesce((SELECT pg_get_userbyid(nspowner)::text FROM pg_namespace WHERE nspname = 'public'), '') AS schema_owner,
		coalesce((SELECT n.nspname::text FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'uuid-ossp'), 'public') AS extension`).
		Scan(&is).Error; err != nil {
		return fmt.Errorf("reading the migration login: %w", err)
	}
	switch {
	case is.Login != login:
		return refuse("it signed in as %s, not as the configured migration login %s", is.Login, login)
	case is.Effective != login:
		return refuse("the login %s runs as the role %s", login, is.Effective)
	case is.Owner != login:
		return refuse("the database is owned by %s, not by the migration login %s", is.Owner, login)
	case is.SchemaOwner == "":
		return refuse("the schema public does not exist")
	case is.Extension != "public":
		return refuse("the extension uuid-ossp is installed in the schema %s, not in public", is.Extension)
	}
	// The database owner is the only member of pg_database_owner. Test effective privileges
	// as well as ownership: a grant to a trusted role can be inherited by another role.
	var creators []string
	if err := conn.Raw(`WITH target AS (SELECT oid, nspowner, nspacl FROM pg_catalog.pg_namespace WHERE nspname = 'public')
		SELECT 'PUBLIC' AS creator FROM target n, pg_catalog.aclexplode(coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
			WHERE a.grantee = 0 AND a.privilege_type = 'CREATE'
		UNION ALL
		SELECT r.rolname::text FROM target n, pg_catalog.pg_roles r
			WHERE r.rolname NOT IN (?, 'pg_database_owner') AND NOT r.rolsuper
				AND (r.oid = n.nspowner OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE'))
		ORDER BY creator`, login).Scan(&creators).Error; err != nil {
		return fmt.Errorf("reading who can create objects in the schema public: %w", err)
	}
	if len(creators) > 0 {
		if is.SchemaOwner == creators[0] {
			return refuse("the schema public is owned by %s", creators[0])
		}
		return refuse("%s holds CREATE on the schema public", strings.Join(creators, ", "))
	}

	// An extension's owner can drop it, with every default that uses it, even when the superuser owns its
	// member objects, as after a trusted extension's install.
	var extension struct{ Name, Owner string }
	if err := conn.Raw(`SELECT e.extname::text AS name, r.rolname::text AS owner FROM pg_extension e
		JOIN pg_roles r ON r.oid = e.extowner
		WHERE e.extnamespace = (SELECT oid FROM pg_namespace WHERE nspname = 'public') AND r.rolname <> ? AND NOT r.rolsuper
		ORDER BY e.extname LIMIT 1`, login).Scan(&extension).Error; err != nil {
		return fmt.Errorf("checking extension ownership in the schema public: %w", err)
	}
	if extension.Name != "" {
		return refuse("the extension %s in the schema public is owned by %s", extension.Name, extension.Owner)
	}

	// Revoking CREATE leaves existing objects in place. Read owner OIDs from the
	// catalogues so the check also sees objects owned by pinned roles.
	var object struct{ Identity, Owner string }
	if err := conn.Raw(`WITH target AS (SELECT oid FROM pg_namespace WHERE nspname = 'public'),
		objects AS (
			SELECT 'pg_class'::regclass AS classid, oid, relowner AS owner FROM pg_class WHERE relnamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_proc'::regclass, oid, proowner FROM pg_proc WHERE pronamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_type'::regclass, oid, typowner FROM pg_type WHERE typnamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_operator'::regclass, oid, oprowner FROM pg_operator WHERE oprnamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_opclass'::regclass, oid, opcowner FROM pg_opclass WHERE opcnamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_opfamily'::regclass, oid, opfowner FROM pg_opfamily WHERE opfnamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_collation'::regclass, oid, collowner FROM pg_collation WHERE collnamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_conversion'::regclass, oid, conowner FROM pg_conversion WHERE connamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_ts_config'::regclass, oid, cfgowner FROM pg_ts_config WHERE cfgnamespace = (SELECT oid FROM target)
			UNION ALL SELECT 'pg_ts_dict'::regclass, oid, dictowner FROM pg_ts_dict WHERE dictnamespace = (SELECT oid FROM target)
		)
		SELECT obj.identity, r.rolname::text AS owner FROM objects o
		JOIN pg_roles r ON r.oid = o.owner
		CROSS JOIN LATERAL pg_identify_object(o.classid, o.oid, 0) obj
		WHERE r.rolname NOT IN (?, 'pg_database_owner') AND NOT r.rolsuper
		ORDER BY obj.identity, r.rolname
		LIMIT 1`, login).Scan(&object).Error; err != nil {
		return fmt.Errorf("checking object ownership in the schema public: %w", err)
	}
	if object.Identity != "" {
		return refuse("%s in the schema public is owned by %s", object.Identity, object.Owner)
	}
	return nil
}
