// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"testing"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// A state from before encryption at rest is a JSON object or exactly null. Neither proves a key.
func TestPlainStatesAreAcceptedWithoutProof(t *testing.T) {
	ring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := storagetest.NewMemory()
	for content, plain := range map[string]bool{
		"null": true, `{"version": 4, "outputs": {"a": [null, {}]}}`: true,
		"null null": false, "nul": false, "1": false, `"null"`: false, "[null]": false, `{"version": 4`: false,
	} {
		if err := store.Put(t.Context(), "state", []byte(content)); err != nil {
			t.Fatal(err)
		}
		opens, sealed, err := openStoredObject(t.Context(), store, ring, "legacy state", "state")
		if err != nil || opens != plain || sealed {
			t.Errorf("%s: accepted %t, a proof %t, %v; want accepted %t and no proof", content, opens, sealed, err, plain)
		}
	}
}
