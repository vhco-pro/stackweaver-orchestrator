// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
)

// childEncryptionKey is the ENCRYPTION_KEY of the processes these tests start.
var childEncryptionKey = strings.Repeat("12", 32)

// childKeyring migrates a fixture database with the key its processes start with.
func childKeyring(t *testing.T) *crypto.Keyring {
	t.Helper()
	keys, err := encryptionkey.Build(func(name string) string {
		if name == encryptionkey.EnvKey {
			return childEncryptionKey
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	return keys.Keyring
}
