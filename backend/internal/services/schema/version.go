// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package schema owns the API's database migration: one global lock, a ledger of one-time data steps
// that an interrupted start finishes, and the schema version a binary refuses to run below.
package schema

import (
	"fmt"
	"strconv"
)

// baseVersion is the schema version this release writes. Raise it whenever the catalogue golden file
// changes (TestCatalogueGolden, scripts/check-schema-version.js): a schema change, a retired column or a
// new recorded step.
const baseVersion = 26

// versionOverride replaces baseVersion in test builds only, through
// -ldflags "-X github.com/michielvha/stackweaver/backend/internal/services/schema.versionOverride=N",
// so a test can build a binary that is older or newer than another. Release builds leave it empty.
var versionOverride string

// BinaryVersion is the schema version this binary writes and accepts. A binary whose override does not
// parse as a positive integer is broken, and every entry point refuses to start with the error.
func BinaryVersion() (int, error) {
	if versionOverride == "" {
		return baseVersion, nil
	}
	v, err := strconv.Atoi(versionOverride)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("parsing the schema version override %q: want a positive integer", versionOverride)
	}
	return v, nil
}

// NewerVersionError reports a database that a newer release migrated, or started migrating.
type NewerVersionError struct {
	Binary   int // the version this binary writes
	Database int // the higher of the database's published and in-progress versions
}

func (e *NewerVersionError) Error() string {
	return fmt.Sprintf("the database schema is at version %d, newer than this release's version %d: "+
		"a newer release migrated it, or started migrating it; run that release or a later one", e.Database, e.Binary)
}

// CheckVersion returns a *NewerVersionError when published or inProgress is above the binary's version.
func CheckVersion(binary, published, inProgress int) error {
	if db := max(published, inProgress); db > binary {
		return &NewerVersionError{Binary: binary, Database: db}
	}
	return nil
}
