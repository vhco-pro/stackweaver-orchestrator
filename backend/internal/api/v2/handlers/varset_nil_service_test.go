// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestEncryptVarsetValueRequiresService(t *testing.T) {
	h := &VariableSetHandlerV2{}
	secret := &models.VariableSetVariable{Sensitive: true, Value: "sample"}
	if err := h.encryptVarsetValue(secret); err == nil {
		t.Fatal("a sensitive value with no variable service must be refused")
	}
	if secret.Encrypted {
		t.Error("a refused value must not be marked encrypted")
	}
	plain := &models.VariableSetVariable{Value: "visible"}
	if err := h.encryptVarsetValue(plain); err != nil || plain.Value != "visible" || plain.Encrypted {
		t.Errorf("a non-sensitive value = (%q, encrypted %v, err %v), want it stored as is", plain.Value, plain.Encrypted, err)
	}
}
