// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func (m *migration) checkEncryptionKeys(ctx context.Context) error {
	ring := m.opts.StateCrypto
	if ring == nil {
		return nil
	}
	record, err := repository.ReadEncryptionKeys(m.conn)
	if err != nil {
		return err
	}
	m.encryptionKeys = record
	if m.existing, err = tableExists(m.conn, "organizations"); err != nil {
		return err
	}
	if len(record) != 0 {
		return repository.CheckEncryptionKeys(record, ring)
	}
	var columns []struct{ TableName, ColumnName string }
	if err := m.conn.Raw("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema()").
		Scan(&columns).Error; err != nil {
		return repository.EncryptionKeyRefusal("the catalogue of encrypted data")
	}
	catalogue := make(map[string]map[string]bool)
	for _, column := range columns {
		if catalogue[column.TableName] == nil {
			catalogue[column.TableName] = make(map[string]bool)
		}
		catalogue[column.TableName][column.ColumnName] = true
	}
	evidence := &keyEvidence{}
	for _, entry := range crypto.EncryptedColumns() {
		if entry.MayBeLegacyPlaintext || !catalogue[entry.Table][entry.Column] {
			continue
		}
		if err := checkColumnKeySamples(m.conn, catalogue[entry.Table], entry, ring, evidence); err != nil {
			return err
		}
	}
	if err := m.checkObjectKeySamples(ctx, catalogue, ring, evidence); err != nil {
		return err
	}
	return evidence.conclude(ctx, m.conn)
}

func (m *migration) registerEncryptionKeys(db *gorm.DB) error {
	if err := checkLockHeld(db); err != nil {
		return err
	}
	if err := CreateEncryptionTables(db); err != nil {
		return err
	}
	if m.opts.StateCrypto == nil {
		return nil
	}
	if err := repository.RegisterEncryptionKeys(db, m.encryptionKeys, m.opts.StateCrypto); err != nil {
		return err
	}
	return repository.SeedDecoySecret(db, m.opts.StateCrypto, m.existing)
}

// CreateEncryptionTables creates the tables of the key record and the keys commands. A start creates
// them after its key check, and keys forget when that check never passed.
func CreateEncryptionTables(db *gorm.DB) error {
	db = db.Session(&gorm.Session{Logger: logger.Discard})
	if err := db.AutoMigrate(&models.EncryptionKey{}, &models.EncryptionKeyHolder{}, &models.PlatformSecret{},
		&models.EncryptionReencryptRun{}, &models.EncryptionForgottenValue{}); err != nil {
		return errors.New("creating the encryption key tables: the database refused a statement")
	}
	return nil
}

// checkColumnKeySamples takes 20 ciphertext values from each end, counting
// JSON members individually. NULLs and unsealed settings never use up a sample.
// A value that stays closed refuses the start, unless its column MayPredateSealing: that one is evidence
// to weigh at the end.
func checkColumnKeySamples(db *gorm.DB, columns map[string]bool, entry crypto.EncryptedColumn, ring *crypto.Keyring, evidence *keyEvidence) error {
	column := fmt.Sprintf("r.%q", entry.Column)
	value, join, member := column, "", "''"
	switch entry.Format {
	case crypto.SealedText:
	case crypto.SealedJSONMembers:
		join = " CROSS JOIN LATERAL jsonb_each_text(NULLIF(" + column + "::jsonb, 'null')) AS member"
		value, member = "member.value", "member.key"
	case crypto.SealedCarriedArtifacts:
		join = " CROSS JOIN LATERAL jsonb_each(NULLIF(" + column + "::jsonb, 'null')) AS project" +
			" CROSS JOIN LATERAL jsonb_each(NULLIF(project.value, 'null')) AS artifact"
		value, member = "artifact.value->>'sealed'", "project.key, artifact.key"
	case crypto.SealedNotificationConfig:
		value = "CASE WHEN jsonb_typeof(" + column + ") = 'string' THEN " + column + "#>>'{}' END"
	case crypto.SealedPlanOutput:
		// As in sealedValuesSQL of the key rotation: only a text marker is a sealed plan.
		join = " CROSS JOIN LATERAL (SELECT " + column + "->'" + models.PlanOutputSealedKey + "' AS marker OFFSET 0) AS plan"
		value = "CASE WHEN jsonb_typeof(plan.marker) = 'string' THEN plan.marker#>>'{}' END"
	case crypto.SealedPrefixedText:
		value = "CASE WHEN starts_with(" + column + ", '" + entry.Prefix + "') THEN substr(" + column + ", " + strconv.Itoa(len(entry.Prefix)+1) + ") END"
	}
	where := " WHERE " + value + " <> ''"
	if entry.Format == crypto.SealedPrefixedText || entry.Format == crypto.SealedPlanOutput {
		where = " WHERE " + value + " IS NOT NULL" // a marker with nothing behind it does not open either
	}
	if entry.SelectorColumn != "" {
		where += fmt.Sprintf(" AND r.%q IS TRUE", entry.SelectorColumn)
	}
	key := fmt.Sprintf("r.%q", entry.RowKey())
	order := key
	if columns["created_at"] {
		order = "r.created_at, " + order
	} else if columns["updated_at"] {
		order = "r.updated_at, " + order
	}
	if member != "''" {
		order += ", " + member
	}
	location := entry.Table + "." + entry.Column
	for _, direction := range []string{"ASC", "DESC"} {
		sampleOrder := strings.ReplaceAll(order, ", ", " "+direction+", ") + " " + direction
		var samples []struct{ RowID, Value string }
		query := fmt.Sprintf("SELECT %s::text AS row_id, %s AS value FROM %q AS r%s%s ORDER BY %s LIMIT 20", key, value, entry.Table, join, where, sampleOrder)
		if err := db.Raw(query).Scan(&samples).Error; err != nil {
			return repository.EncryptionKeyRefusal(location)
		}
		for _, sample := range samples {
			ciphertext := sample.Value
			if entry.Format == crypto.SealedNotificationConfig {
				ciphertext = strings.TrimPrefix(ciphertext, ansible.SealedNotificationConfigPrefix)
			}
			if opened, err := ring.Decrypt(ciphertext); err == nil && opened != "" {
				evidence.proven = evidence.proven || !entry.MayPredateSealing
				continue
			}
			if !entry.MayPredateSealing {
				return repository.EncryptionKeyRefusal(location)
			}
			evidence.add(unopenedValue{location + " " + sample.RowID, entry.Table, entry.RowKey(), sample.RowID})
		}
	}
	return nil
}
