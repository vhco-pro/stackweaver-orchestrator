// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/google/uuid"
)

// publication stands for the stored row a capability is issued for.
var publication = uuid.MustParse("11111111-1111-4111-8111-111111111111")

func TestArtifactToken_MintVerify(t *testing.T) {
	SetArtifactTokenSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { SetArtifactTokenSecret(nil) })

	scope := artifactScope("dev-test", "swinstall", "1.0.0", publication)
	tok := mintArtifactToken(scope)
	if tok == "" {
		t.Fatal("mintArtifactToken returned empty with a secret set")
	}

	if !verifyArtifactToken(tok, scope) {
		t.Error("valid token for its own scope must verify")
	}
	// A token for one version must not work for another (scope binding).
	if verifyArtifactToken(tok, artifactScope("dev-test", "swinstall", "2.0.0", publication)) {
		t.Error("token verified for a different version scope")
	}
	if verifyArtifactToken(tok, artifactScope("other", "swinstall", "1.0.0", publication)) {
		t.Error("token verified for a different namespace scope")
	}
	// Tampered signature is rejected.
	if verifyArtifactToken(tok+"x", scope) {
		t.Error("tampered token verified")
	}
	// Garbage is rejected.
	if verifyArtifactToken("not-a-token", scope) {
		t.Error("malformed token verified")
	}
}

func TestArtifactToken_DisabledWhenNoSecret(t *testing.T) {
	SetArtifactTokenSecret(nil)
	scope := artifactScope("dev-test", "swinstall", "1.0.0", publication)
	if got := mintArtifactToken(scope); got != "" {
		t.Errorf("mintArtifactToken = %q, want empty when signing disabled", got)
	}
	if verifyArtifactToken("anything", scope) {
		t.Error("verifyArtifactToken must fail closed when signing disabled")
	}
}

// A provider version's capability token never opens a module archive, even with matching names.
func TestModuleArchiveScopeIsDistinctFromProviders(t *testing.T) {
	SetArtifactTokenSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { SetArtifactTokenSecret(nil) })
	tok := mintArtifactToken(artifactScope("org", "greeting", "1.0.0", publication))
	if verifyArtifactToken(tok, moduleArchiveScope("org", "greeting", "null", "1.0.0", publication)) {
		t.Fatal("a provider token opened a module archive")
	}
	if !verifyArtifactToken(mintArtifactToken(moduleArchiveScope("org", "greeting", "null", "1.0.0", publication)), moduleArchiveScope("org", "greeting", "null", "1.0.0", publication)) {
		t.Fatal("a module archive token did not verify for its own scope")
	}
}

// A capability is for one publication: the same address published again is another one.
func TestArtifactScopeNamesThePublication(t *testing.T) {
	SetArtifactTokenSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { SetArtifactTokenSecret(nil) })
	again := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	if verifyArtifactToken(mintArtifactToken(artifactScope("org", "widget", "1.0.0", publication)), artifactScope("org", "widget", "1.0.0", again)) {
		t.Error("a provider token opened another publication of its version")
	}
	if verifyArtifactToken(mintArtifactToken(moduleArchiveScope("org", "greeting", "null", "1.0.0", publication)), moduleArchiveScope("org", "greeting", "null", "1.0.0", again)) {
		t.Error("a module token opened another publication of its version")
	}
}
