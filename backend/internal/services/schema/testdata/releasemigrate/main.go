// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Command releasemigrate migrates one database as the API of the release it is built in does at its
// start. The schema package's upgrade tests copy it into the tree of a release tag and run it there,
// in its own process, against a throwaway database: unlike baselinemigrate it leaves the release's
// recorded schema version and steps as well as its tables. It opens one pool, migrates and exits.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func main() {
	db, err := gorm.Open(postgres.Open(os.Args[1]), &gorm.Config{})
	if err == nil {
		err = db.Exec(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`).Error
	}
	if err == nil {
		err = schema.Migrate(context.Background(), db, schema.Options{})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
