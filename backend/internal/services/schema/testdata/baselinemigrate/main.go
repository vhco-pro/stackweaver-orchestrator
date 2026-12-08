// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Command baselinemigrate migrates one database with the models of the core module it is built in.
// The schema package's upgrade tests copy it into the extracted baseline core tag and run it there,
// in its own process, against a throwaway database (#1119): the only way to apply the previous
// release's models from this module. It opens one pool, migrates and exits, so no pool outlives it;
// the tests themselves open databases only through core/dbtest.
package main

import (
	"fmt"
	"os"

	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func main() {
	db, err := gorm.Open(postgres.Open(os.Args[1]), &gorm.Config{})
	if err == nil {
		err = db.Exec(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`).Error
	}
	if err == nil {
		err = models.AutoMigrate(db)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
