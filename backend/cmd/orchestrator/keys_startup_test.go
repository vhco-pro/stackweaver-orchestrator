// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
)

func TestWrongEncryptionKeyRefusesEstablishedRecord(t *testing.T) {
	db, dsn := schematest.StartupDatabase(t)
	redis := miniredis.RunT(t)
	env := append(schematest.DatabaseEnvironment(dsn),
		"REDIS_HOST="+redis.Host(), "REDIS_PORT="+redis.Port(), "REDIS_DB=1",
	)
	dir := t.TempDir()
	api := buildKeyStartupBinary(t, dir, "stackweaver-api", "../api")
	orchestrator := buildKeyStartupBinary(t, dir, "stackweaver-orchestrator", ".")
	key := make([]byte, 32)
	rand.Read(key)
	migrateCtx, cancelMigrate := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancelMigrate()
	migrate := exec.CommandContext(migrateCtx, api, "migrate") //nolint:gosec // G204: runs the API this test built
	migrate.Dir = dir
	migrate.Env = append(env, "ENCRYPTION_KEY="+hex.EncodeToString(key))
	if err := migrate.Run(); err != nil {
		t.Fatalf("establishing the encryption record through the API: %v", err)
	}
	var recordExists bool
	if err := db.Raw("SELECT to_regclass('encryption_keys') IS NOT NULL").Scan(&recordExists).Error; err != nil {
		t.Fatal(err)
	}
	if !recordExists {
		t.Error("the API did not establish its encryption key record")
	}

	rand.Read(key)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, orchestrator) //nolint:gosec // G204: runs the orchestrator this test built
	cmd.Dir = dir
	cmd.Env = append(env, "ENCRYPTION_KEY="+hex.EncodeToString(key))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil {
		t.Fatal("the orchestrator kept running instead of rejecting the wrong key")
	}
	if !errors.As(err, &exit) || exit.ExitCode() != 1 ||
		!bytes.Contains(out, []byte("ENCRYPTION_KEY")) || !bytes.Contains(out, []byte("keys")) {
		t.Fatal("the orchestrator did not exit non-zero with the startup key refusal")
	}
}

func buildKeyStartupBinary(t *testing.T, dir, name, pkg string) string {
	t.Helper()
	bin := filepath.Join(dir, name)
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, pkg) //nolint:gosec // G204: builds a local package into a test temp dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", name, err, out)
	}
	return bin
}
