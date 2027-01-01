// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import "testing"

func TestRunSecretRecordRemainsUnknownWhenApplyIsRequeued(t *testing.T) {
	testMutationPreparationWithRecord(t, []string{"TFC_RUN_ID", "token"}, true, true, "", "erased requeue")
}
