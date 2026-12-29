// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"errors"
	"fmt"

	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// checkAnsibleConfigKey runs under the migration lock before the database is changed. A damaged
// row still errors when it is read, but one readable row is enough to confirm the installed key.
func checkAnsibleConfigKey(db *gorm.DB) error {
	if !models.PlanOutputSealing() {
		return nil
	}
	var present bool
	if err := db.Raw("SELECT to_regclass('ansible_configs') IS NOT NULL").Scan(&present).Error; err != nil {
		return fmt.Errorf("looking up the Ansible configuration table: %w", err)
	}
	if !present {
		return nil
	}
	rows, err := db.Model(&models.AnsibleConfig{}).Select("config_content").
		Where("starts_with(config_content, ?)", models.AnsibleConfigSealedPrefix).Rows()
	if err != nil {
		return fmt.Errorf("reading encrypted Ansible configurations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	found := false
	for rows.Next() {
		found = true
		var stored string
		if err := rows.Scan(&stored); err != nil {
			return fmt.Errorf("scanning encrypted Ansible configuration: %w", err)
		}
		var content models.AnsibleConfigContent
		if content.Scan(stored) == nil {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading encrypted Ansible configurations: %w", err)
	}
	if found {
		return errors.New("checking ENCRYPTION_KEY: it opens none of the saved Ansible configurations")
	}
	return nil
}

func (m *migration) sealAnsibleConfigs(db *gorm.DB) error {
	// The separate migration command may run while an API that only reads plaintext still serves.
	if m.opts.RefuseAuditLegacyRename || !models.PlanOutputSealing() {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var rows []models.AnsibleConfig
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "config_content").
			Where("config_content <> '' AND NOT starts_with(config_content, ?)", models.AnsibleConfigSealedPrefix).
			Order("id").Find(&rows).Error; err != nil {
			return fmt.Errorf("reading plaintext Ansible configurations: %w", err)
		}
		for _, row := range rows {
			// UpdateColumn writes through AnsibleConfigContent.Value without changing updated_at.
			if err := tx.Model(&models.AnsibleConfig{}).Where("id = ?", row.ID).
				UpdateColumn("config_content", row.ConfigContent).Error; err != nil {
				return fmt.Errorf("sealing Ansible configuration %s: %w", row.ID, err)
			}
		}
		return nil
	})
}
