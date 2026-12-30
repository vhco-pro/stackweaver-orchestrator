// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyrotation

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// ColumnCounts describes the ciphertext in the registry's columns, without any of its bytes. A value
// is counted by the key it names. Counting does not verify its seal.
type ColumnCounts struct {
	ByKey     map[string]int64
	Legacy    int64
	Malformed int64
	// Unsealed are the values of prefixed columns from before those were sealed. No key protects them.
	Unsealed int64
	// GivenUp are the values that keys forget left unreadable. They are in no other count.
	GivenUp int64
	// AmbiguousVCSTokens are the locations of tokens that are plaintext from before tokens were
	// encrypted, or ciphertext whose key is not held.
	AmbiguousVCSTokens []string
}

// CountColumns counts every stored value of the registry's columns. It works before the first
// migration too, when some of them do not exist.
func CountColumns(ctx context.Context, db *gorm.DB, ring *crypto.Keyring) (ColumnCounts, error) {
	counts := ColumnCounts{ByKey: make(map[string]int64)}
	givenUp, err := givenUpValues(ctx, db)
	if err != nil {
		return counts, err
	}
	columns, err := presentColumns(ctx, db)
	if err != nil {
		return counts, err
	}
	for _, entry := range columns {
		if entry.Format == crypto.SealedPlanOutput {
			if err := counts.addPlanOutputs(ctx, db, entry); err != nil {
				return counts, err
			}
			continue
		}
		err := visitColumn(ctx, db, entry, "", func(row storedColumn) error {
			err := row.values(func(member, sealed string) error {
				location := row.location(member)
				id, named := crypto.SealedKeyID(sealed)
				switch {
				case isGivenUp(givenUp, location, sealed):
					counts.GivenUp++
				case named:
					counts.ByKey[id]++
				case crypto.IsSealedEnvelope(sealed), sealed == "":
					counts.Malformed++
				case entry.MayBeLegacyPlaintext:
					if _, err := ring.Decrypt(sealed); err != nil {
						counts.AmbiguousVCSTokens = append(counts.AmbiguousVCSTokens, location)
						return nil
					}
					counts.Legacy++
				default:
					counts.Legacy++
				}
				return nil
			})
			if errors.Is(err, errColumnFormat) {
				return fmt.Errorf("reading %s: %w", row.location(""), err)
			}
			return err
		})
		if err != nil {
			return counts, err
		}
		if entry.Format == crypto.SealedPrefixedText {
			var unsealed int64
			if err := db.WithContext(ctx).Raw(fmt.Sprintf("SELECT count(*) FROM %q AS r WHERE %s", entry.Table, unsealedSQL(entry))).Scan(&unsealed).Error; err != nil {
				return counts, fmt.Errorf("counting %s.%s: %w", entry.Table, entry.Column, sanitized(ctx, err))
			}
			counts.Unsealed += unsealed
		}
	}
	return counts, nil
}

// addPlanOutputs counts the saved plan documents in the database, because each can be many megabytes.
// keys forget leaves none of them behind, so none can be a value it gave up.
func (c *ColumnCounts) addPlanOutputs(ctx context.Context, db *gorm.DB, entry column) error {
	from, value := sealedValuesSQL(entry)
	var heads []struct {
		Head  string
		Count int64
	}
	if err := db.WithContext(ctx).Raw(fmt.Sprintf("SELECT left(%s, %d) AS head, count(*) AS count FROM %q AS r CROSS JOIN LATERAL%s WHERE %s IS NOT NULL GROUP BY 1",
		value, crypto.EnvelopeOverhead+1, entry.Table, strings.TrimPrefix(from, " FROM"), value)).Scan(&heads).Error; err != nil {
		return fmt.Errorf("counting %s.%s: %w", entry.Table, entry.Column, sanitized(ctx, err))
	}
	for _, head := range heads {
		id, named := crypto.SealedKeyID(head.Head)
		switch {
		case named:
			c.ByKey[id] += head.Count
		case crypto.IsSealedEnvelope(head.Head), head.Head == "":
			c.Malformed += head.Count
		default:
			c.Legacy += head.Count
		}
	}
	return nil
}

// unopenedValues names the values that no held key opens in the columns that MayPredateSealing. A start
// accepts such a value, so this is where an operator still finds it. Plan documents are opened only on
// request, because each can be many megabytes and a long transaction holds up keys retire.
func unopenedValues(ctx context.Context, db *gorm.DB, ring *crypto.Keyring, opts StatusOptions) ([]string, error) {
	givenUp, err := givenUpValues(ctx, db)
	if err != nil {
		return nil, err
	}
	columns, err := presentColumns(ctx, db)
	if err != nil {
		return nil, err
	}
	owners, err := schema.ReadOwners(ctx, db)
	if err != nil {
		return nil, err
	}
	var unopened []string
	for _, entry := range columns {
		if !entry.MayPredateSealing || entry.Format == crypto.SealedPlanOutput && !opts.PlanOutputs {
			continue
		}
		if err := visitColumn(ctx, db, entry, "", func(row storedColumn) error {
			opens := true
			err := row.values(func(member, sealed string) error {
				if isGivenUp(givenUp, row.location(member), sealed) {
					return nil
				}
				plain, err := ring.Decrypt(sealed)
				opens = err == nil && plain != ""
				return nil
			})
			if err != nil && !errors.Is(err, errColumnFormat) {
				return err
			}
			if err != nil || !opens {
				unopened = append(unopened, fmt.Sprintf("%s (%s)", row.location(""), owners.Organization(ctx, entry.Table, entry.RowKey(), row.RowID)))
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return unopened, nil
}

// StatusOptions says what Status reads beyond its defaults.
type StatusOptions struct {
	// PlanOutputs also opens every stored plan output, to name those that no held key opens.
	PlanOutputs bool
}

// Status describes the keys, their holders and what is stored under each, for a person. tx is one
// read-only snapshot. The terms are the ones the guides define.
func Status(ctx context.Context, tx *gorm.DB, ring *crypto.Keyring, opts StatusOptions) (string, error) {
	record, err := repository.ReadEncryptionKeys(tx.WithContext(ctx))
	if err != nil {
		return "", err
	}
	observed, err := databaseTime(ctx, tx)
	if err != nil {
		return "", err
	}
	var holders []models.EncryptionKeyHolder
	if len(record) != 0 {
		if holders, err = repository.LiveEncryptionKeyHolders(tx.WithContext(ctx)); err != nil {
			return "", err
		}
	}
	counts, err := CountColumns(ctx, tx, ring)
	if err != nil {
		return "", err
	}
	unopened, err := unopenedValues(ctx, tx, ring, opts)
	if err != nil {
		return "", err
	}
	last, err := lastPass(ctx, tx)
	if err != nil {
		return "", err
	}
	return formatStatus(record, holders, counts, unopened, opts, last, ring, observed), nil
}

// lastPass returns the newest pass, or none in a database that has recorded none.
func lastPass(ctx context.Context, tx *gorm.DB) ([]models.EncryptionReencryptRun, error) {
	var exists bool
	if err := tx.WithContext(ctx).Raw("SELECT to_regclass(format('%I.encryption_reencrypt_runs', current_schema())) IS NOT NULL").Scan(&exists).Error; err != nil {
		return nil, fmt.Errorf("reading the re-encryption passes: %w", sanitized(ctx, err))
	}
	if !exists {
		return nil, nil
	}
	var runs []models.EncryptionReencryptRun
	if err := tx.WithContext(ctx).Order("started_at DESC").Limit(1).Find(&runs).Error; err != nil {
		return nil, fmt.Errorf("reading the re-encryption passes: %w", sanitized(ctx, err))
	}
	return runs, nil
}

func formatStatus(record []models.EncryptionKey, holders []models.EncryptionKeyHolder, counts ColumnCounts, unopened []string, opts StatusOptions, last []models.EncryptionReencryptRun, ring *crypto.Keyring, observed time.Time) string {
	var out strings.Builder
	fmt.Fprintln(&out, "Key ID  State  Values in columns")
	if len(record) == 0 {
		fmt.Fprintln(&out, "No encryption key record")
	}
	unregistered := maps.Clone(counts.ByKey)
	for i := range record {
		key := &record[i]
		label := "Key not held"
		switch {
		case key.Active:
			label = "Active key"
		case key.ForgottenAt != nil:
			label = "Forgotten key"
		case key.RetiredAt != nil:
			label = "Retired key"
		case ring.Holds(key.KeyID) || slices.ContainsFunc(holders, func(holder models.EncryptionKeyHolder) bool {
			return slices.Contains(holder.KeyIDs, key.KeyID)
		}):
			label = "Held key"
		}
		fmt.Fprintf(&out, "%s  %s  %d\n", key.KeyID, label, counts.ByKey[key.KeyID])
		delete(unregistered, key.KeyID)
	}
	for _, id := range slices.Sorted(maps.Keys(unregistered)) {
		fmt.Fprintf(&out, "%s  Unregistered key  %d\n", id, unregistered[id])
	}
	fmt.Fprintf(&out, "Legacy values in columns: %d\n", counts.Legacy)
	fmt.Fprintf(&out, "Damaged envelopes in columns: %d\n", counts.Malformed)
	if counts.Unsealed > 0 {
		fmt.Fprintf(&out, "Values stored without encryption in columns: %d. Run keys reencrypt to seal them\n", counts.Unsealed)
	}
	if counts.GivenUp > 0 {
		fmt.Fprintf(&out, "Values given up with keys forget and still stored: %d\n", counts.GivenUp)
	}
	if len(unopened) > 0 {
		fmt.Fprintf(&out, "Values that no held key opens, so the current key does not protect them: %d\n", len(unopened))
		for _, location := range unopened {
			fmt.Fprintln(&out, "Unprotected value:", location)
		}
	}
	opened := "notification URLs and Ansible configurations"
	if opts.PlanOutputs {
		opened = "notification URLs, Ansible configurations and plan outputs"
	} else {
		fmt.Fprintln(&out, "Plan outputs are counted and not opened here. keys status --plan-outputs opens each of them, which can take long")
	}
	fmt.Fprintf(&out, "Opened here: %s. Other columns are counted by the key their values name. Stored objects are not checked\n", opened)
	fmt.Fprintln(&out, "keys forget without a confirmation changes nothing and names every value and stored object that no held key opens")
	for _, token := range counts.AmbiguousVCSTokens {
		fmt.Fprintln(&out, "Ambiguous VCS token:", token)
	}
	if previous, until := repository.SigningWindow(record, observed); previous != "" {
		fmt.Fprintf(&out, "Signing window open for %s until %s\n", previous, until.UTC().Format(time.RFC3339))
	} else {
		fmt.Fprintln(&out, "Signing window closed")
	}
	if len(last) == 0 {
		fmt.Fprintln(&out, "No re-encryption pass yet")
	} else {
		fmt.Fprintf(&out, "Last re-encryption pass: %s, for key %s, started %s, %d failures\n",
			last[0].Status, last[0].TargetKeyID, last[0].StartedAt.UTC().Format(time.RFC3339), last[0].Failures)
	}
	if len(holders) == 0 {
		fmt.Fprintln(&out, "No live process holds the keys")
	}
	for _, holder := range holders {
		fmt.Fprintf(&out, "%s %s holds [%s], wants %s, seals with %s since %s\n", holder.Component, holder.InstanceID,
			strings.Join(holder.KeyIDs, ", "), holder.WantedKeyID, holder.SealingKeyID, holder.SealingSince.UTC().Format(time.RFC3339))
	}
	return out.String()
}
