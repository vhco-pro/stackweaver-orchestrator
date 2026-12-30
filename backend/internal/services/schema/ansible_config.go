// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"fmt"

	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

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
