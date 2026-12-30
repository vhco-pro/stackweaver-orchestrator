// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package keyrotation works on everything the installation stores under its encryption keys. It counts
// the stored values by key, seals them again under the active key, retires a key nothing needs, and
// gives up the values of a lost one. The `stackweaver-api keys` commands call it.
package keyrotation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// columnPage is how many rows one query reads. A plan output can hold many megabytes, so those rows
// are read one at a time.
const columnPage = 200

// errColumnFormat reports a stored document that does not have its column's shape.
var errColumnFormat = errors.New("the stored document does not have the shape of its column")

// column is a registry entry the database has, with the type of its table's key.
type column struct {
	crypto.EncryptedColumn
	keyType string
}

// storedColumn is one row's whole value in a registry column, as text.
type storedColumn struct {
	entry column
	RowID string
	Value string
}

// location names one sealed value for a person: its table, column and row, and its member of a
// document. It never holds the value.
func (c storedColumn) location(member string) string {
	name := c.entry.Table + "." + c.entry.Column + " " + c.RowID
	if member != "" {
		name += " " + member
	}
	return name
}

// presentColumns returns the registry entries the database has. A database from before a column was
// added does not have it.
func presentColumns(ctx context.Context, db *gorm.DB) ([]column, error) {
	type location struct{ TableName, ColumnName string }
	var rows []struct{ TableName, ColumnName, UdtName string }
	if err := db.WithContext(ctx).Raw("SELECT table_name, column_name, udt_name FROM information_schema.columns WHERE table_schema = current_schema()").
		Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("reading the catalogue of encrypted columns: %w", sanitized(ctx, err))
	}
	types := make(map[location]string, len(rows))
	for _, row := range rows {
		types[location{row.TableName, row.ColumnName}] = row.UdtName
	}
	var present []column
	for _, entry := range crypto.EncryptedColumns() {
		if types[location{entry.Table, entry.Column}] != "" {
			present = append(present, column{entry, types[location{entry.Table, entry.RowKey()}]})
		}
	}
	return present, nil
}

// everyColumn is presentColumns for the commands whose answer must cover the whole registry. They
// refuse a database that lacks one of its columns, rather than leave it out in silence.
func everyColumn(ctx context.Context, db *gorm.DB) ([]column, error) {
	columns, err := presentColumns(ctx, db)
	if err != nil {
		return nil, err
	}
	for _, entry := range crypto.EncryptedColumns() {
		if !slices.ContainsFunc(columns, func(c column) bool { return c.Table == entry.Table && c.Column == entry.Column }) {
			return nil, fmt.Errorf("the database has no column %s.%s: start the API of this release first", entry.Table, entry.Column)
		}
	}
	return columns, nil
}

// sealedValuesSQL is the FROM item that yields the ciphertexts of the row r in entry's column, and
// the expression of one of them.
func sealedValuesSQL(entry column) (from, value string) {
	stored := fmt.Sprintf("r.%q", entry.Column)
	switch entry.Format {
	case crypto.SealedJSONMembers:
		return " FROM jsonb_each_text(NULLIF(" + stored + "::jsonb, 'null')) AS member", "member.value"
	case crypto.SealedCarriedArtifacts:
		return " FROM jsonb_each(NULLIF(" + stored + "::jsonb, 'null')) AS project" +
			" CROSS JOIN LATERAL jsonb_each(NULLIF(project.value, 'null')) AS artifact", "artifact.value->>'sealed'"
	case crypto.SealedNotificationConfig:
		return "", "CASE WHEN jsonb_typeof(" + stored + ") = 'string' THEN regexp_replace(" + stored + "#>>'{}', '^" +
			ansible.SealedNotificationConfigPrefix + "', '') END"
	case crypto.SealedPlanOutput:
		// The subquery unpacks the document once. Its reader takes a marker that is not text for a member
		// of a plaintext plan.
		return " FROM (SELECT " + stored + "->'" + models.PlanOutputSealedKey + "' AS marker OFFSET 0) AS plan",
			"CASE WHEN jsonb_typeof(plan.marker) = 'string' THEN plan.marker#>>'{}' END"
	case crypto.SealedPrefixedText:
		return "", "CASE WHEN starts_with(" + stored + ", " + quoteLiteral(entry.Prefix) + ") THEN substr(" + stored + ", " + fmt.Sprint(len(entry.Prefix)+1) + ") END"
	case crypto.SealedText:
	}
	return "", stored
}

// quoteLiteral writes s as a SQL string literal. The prefixes it quotes are constants of the registry.
func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// visitColumn calls visit for every row whose column holds a sealed value, in primary-key order. A
// prefix or a plan marker with nothing behind it is a sealed value too, one that has lost its content.
// notUnder leaves out the values that name that key; an empty one leaves out nothing.
func visitColumn(ctx context.Context, db *gorm.DB, entry column, notUnder string, visit func(storedColumn) error) error {
	from, value := sealedValuesSQL(entry)
	present := " <> ''"
	if entry.Format == crypto.SealedPrefixedText || entry.Format == crypto.SealedPlanOutput {
		present = " IS NOT NULL"
	}
	condition := "EXISTS (SELECT 1" + from + " WHERE " + value + present
	var args []any
	if notUnder != "" {
		condition += " AND " + value + " NOT LIKE ?"
		args = append(args, crypto.EnvelopePrefix+notUnder+":%")
	}
	condition += ")"
	if entry.SelectorColumn != "" {
		condition += fmt.Sprintf(" AND r.%q IS TRUE", entry.SelectorColumn)
	}
	return visitRows(ctx, db, entry, condition, args, visit)
}

// unsealedSQL selects the rows r whose prefixed column holds a value from before the column was sealed.
func unsealedSQL(entry column) string {
	stored := fmt.Sprintf("r.%q", entry.Column)
	return stored + " <> '' AND NOT starts_with(" + stored + ", " + quoteLiteral(entry.Prefix) + ")"
}

// visitRows calls visit for every row that meets condition, in primary-key order.
func visitRows(ctx context.Context, db *gorm.DB, entry column, condition string, selector []any, visit func(storedColumn) error) error {
	key := fmt.Sprintf("r.%q", entry.RowKey())
	query := fmt.Sprintf("SELECT %s::text AS row_id, r.%q::text AS value FROM %q AS r WHERE %s", key, entry.Column, entry.Table, condition)
	page := columnPage
	if entry.Format == crypto.SealedPlanOutput {
		page = 1
	}
	after, started := "", false
	for {
		sql, args := query, slices.Clone(selector)
		if started {
			sql += fmt.Sprintf(" AND %s > CAST(? AS %q)", key, entry.keyType)
			args = append(args, after)
		}
		var rows []storedColumn
		if err := db.WithContext(ctx).Raw(sql+fmt.Sprintf(" ORDER BY %s LIMIT %d", key, page), args...).Scan(&rows).Error; err != nil {
			return fmt.Errorf("reading %s.%s: %w", entry.Table, entry.Column, sanitized(ctx, err))
		}
		for _, row := range rows {
			row.entry = entry
			if err := visit(row); err != nil {
				return err
			}
		}
		if len(rows) < page {
			return nil
		}
		after, started = rows[len(rows)-1].RowID, true
	}
}

// sanitized keeps a statement's parameters, which can be ciphertext, out of an error. A cancelled
// context stays recognisable.
func sanitized(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errors.New("the database query failed")
}

// rewrite returns the column's document with every sealed value replaced by what replace returns for
// it. An empty replacement takes a member out of its document. replace gets the member's name, which
// is empty for a column that holds one value.
func (c storedColumn) rewrite(replace func(member, sealed string) (string, error)) (string, error) {
	switch c.entry.Format {
	case crypto.SealedJSONMembers:
		var members map[string]*string
		if err := json.Unmarshal([]byte(c.Value), &members); err != nil {
			return "", errColumnFormat
		}
		for _, name := range slices.Sorted(maps.Keys(members)) {
			if members[name] == nil || *members[name] == "" {
				continue
			}
			sealed, err := replace(name, *members[name])
			if err != nil {
				return "", err
			}
			if sealed == "" {
				delete(members, name)
				continue
			}
			members[name] = &sealed
		}
		return encoded(members)
	case crypto.SealedCarriedArtifacts:
		var projects map[string]map[string]map[string]json.RawMessage
		if err := json.Unmarshal([]byte(c.Value), &projects); err != nil {
			return "", errColumnFormat
		}
		for _, project := range slices.Sorted(maps.Keys(projects)) {
			for _, name := range slices.Sorted(maps.Keys(projects[project])) {
				artifact := projects[project][name]
				var stored string
				if raw, ok := artifact["sealed"]; !ok || json.Unmarshal(raw, &stored) != nil || stored == "" {
					continue
				}
				sealed, err := replace(project+"/"+name, stored)
				if err != nil {
					return "", err
				}
				if sealed == "" {
					delete(projects[project], name)
					continue
				}
				raw, err := json.Marshal(sealed)
				if err != nil {
					return "", err
				}
				artifact["sealed"] = raw
			}
		}
		return encoded(projects)
	case crypto.SealedNotificationConfig:
		var text string
		if err := json.Unmarshal([]byte(c.Value), &text); err != nil {
			return "", errColumnFormat
		}
		stored, marked := strings.CutPrefix(text, ansible.SealedNotificationConfigPrefix)
		sealed, err := replace("", stored)
		if err != nil {
			return "", err
		}
		if marked && sealed != "" {
			sealed = ansible.SealedNotificationConfigPrefix + sealed
		}
		return encoded(sealed)
	case crypto.SealedPlanOutput:
		var document map[string]json.RawMessage
		if err := json.Unmarshal([]byte(c.Value), &document); err != nil {
			return "", errColumnFormat
		}
		var stored string
		if err := json.Unmarshal(document[models.PlanOutputSealedKey], &stored); err != nil {
			return "", errColumnFormat
		}
		sealed, err := replace("", stored)
		if err != nil {
			return "", err
		}
		if sealed == "" {
			// Nothing of a plan is left without its sealed document.
			return "", nil
		}
		raw, err := json.Marshal(sealed)
		if err != nil {
			return "", err
		}
		document[models.PlanOutputSealedKey] = raw
		return encoded(document)
	case crypto.SealedPrefixedText:
		stored, marked := strings.CutPrefix(c.Value, c.entry.Prefix)
		sealed, err := replace("", stored)
		if err != nil {
			return "", err
		}
		if marked && sealed != "" {
			sealed = c.entry.Prefix + sealed
		}
		return sealed, nil
	case crypto.SealedText:
	}
	return replace("", c.Value)
}

func encoded(document any) (string, error) {
	raw, err := json.Marshal(document)
	return string(raw), err
}

// values calls visit for every sealed value of the column's document.
func (c storedColumn) values(visit func(member, sealed string) error) error {
	_, err := c.rewrite(func(member, sealed string) (string, error) { return sealed, visit(member, sealed) })
	return err
}

// replaceIn stores value over the one that was read and reports false when the row holds another one
// by now. clearSelector also clears the flag that says the column is encrypted.
func (c storedColumn) replaceIn(ctx context.Context, db *gorm.DB, value string, clearSelector bool) (bool, error) {
	stored := any(value)
	if value == "" && c.entry.Format == crypto.SealedPlanOutput {
		stored = nil
	}
	set := fmt.Sprintf("%q = ?", c.entry.Column)
	switch c.entry.Format {
	case crypto.SealedText, crypto.SealedPrefixedText:
	case crypto.SealedJSONMembers, crypto.SealedCarriedArtifacts, crypto.SealedNotificationConfig, crypto.SealedPlanOutput:
		set = fmt.Sprintf("%q = ?::jsonb", c.entry.Column)
	}
	if clearSelector && c.entry.SelectorColumn != "" {
		set += fmt.Sprintf(", %q = false", c.entry.SelectorColumn)
	}
	res := db.WithContext(ctx).Exec(fmt.Sprintf("UPDATE %q SET %s WHERE %q = CAST(? AS %q) AND %q::text = ?",
		c.entry.Table, set, c.entry.RowKey(), c.entry.keyType, c.entry.Column), stored, c.RowID, c.Value)
	if res.Error != nil {
		return false, fmt.Errorf("writing %s: %w", c.location(""), sanitized(ctx, res.Error))
	}
	return res.RowsAffected == 1, nil
}
