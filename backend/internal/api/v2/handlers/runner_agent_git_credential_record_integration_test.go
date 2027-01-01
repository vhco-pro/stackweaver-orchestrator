// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

type blockedGitRecordMinter struct {
	entered, proceed chan struct{}
	value            string
}

func (m blockedGitRecordMinter) RepositoryToken(ctx context.Context, _ *models.VCSConnection, _ string) (string, error) {
	close(m.entered)
	select {
	case <-m.proceed:
		return m.value, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func TestBrokerRechecksCredentialChangedDuringHandout(t *testing.T) {
	t.Run("edit", func(t *testing.T) {
		checkBrokerCredentialChangedDuringHandout(t, "edit", http.StatusServiceUnavailable)
	})
	t.Run("replacement", func(t *testing.T) {
		checkBrokerCredentialChangedDuringHandout(t, "replacement", http.StatusServiceUnavailable)
	})
	t.Run("revocation", func(t *testing.T) {
		checkBrokerCredentialChangedDuringHandout(t, "revocation", http.StatusNotFound)
	})
}

func checkBrokerCredentialChangedDuringHandout(t *testing.T, change string, wantStatus int) {
	t.Helper()
	b := setupBrokerFixture(t)
	ring := artifactTestKeyring(t)
	b.handler.cryptoService = ring
	credential := b.credential(t, b.orgA, models.GitCredentialKindGitHubApp, "github.com", "acme", "")
	if err := b.repo.GrantWorkspaces(t.Context(), credential.ID, []string{b.runWS.ID}); err != nil {
		t.Fatal("granting the fixture credential")
	}
	sealed, err := ring.Encrypt("[]")
	if err != nil {
		t.Fatal("sealing the known-empty fixture")
	}
	row := models.JobSecretRecord{RunID: &b.run.ID, Phase: "plan", Entries: sealed}
	if err := b.db.Create(&row).Error; err != nil {
		t.Fatal("creating the known-empty phase record")
	}

	minter := blockedGitRecordMinter{entered: make(chan struct{}), proceed: make(chan struct{}), value: "stale-minted-fixture"}
	b.handler.tokenMinter = minter
	type result struct {
		status int
		answer runnercontract.GitCredentialAnswer
	}
	done := make(chan result, 1)
	go func() {
		code, answer := b.ask(t, "https", "github.com", "acme/modules")
		done <- result{code, answer}
	}()
	select {
	case <-minter.entered:
	case res := <-done:
		t.Fatalf("the credential request did not reach the minter, status %d", res.status)
	case <-t.Context().Done():
		t.Fatal("the credential request did not reach the minter")
	}
	wantName := credential.Name
	const replacementValue = "replacement-fixture-secret"
	func() {
		defer close(minter.proceed)
		switch change {
		case "edit":
			edited := *credential
			edited.PathPrefix = "acme/modules"
			if err := b.repo.Update(t.Context(), credential, &edited, b.cipher.Decrypt); err != nil {
				t.Fatal("editing the granted fixture credential")
			}
		case "replacement":
			replacement := b.credential(t, b.orgA, models.GitCredentialKindHTTPSToken, "github.com", "acme/modules", replacementValue)
			if err := b.repo.GrantWorkspaces(t.Context(), replacement.ID, []string{b.runWS.ID}); err != nil {
				t.Fatal("granting the replacement fixture credential")
			}
			wantName = replacement.Name
			fallthrough
		case "revocation":
			if err := b.repo.RevokeWorkspaces(t.Context(), credential.ID, []string{b.runWS.ID}); err != nil {
				t.Fatal("revoking the original fixture credential")
			}
		}
	}()
	res := <-done
	wantReason := ""
	if wantStatus == http.StatusNotFound {
		wantReason = runnercontract.GitCredentialNoGrant
	}
	if res.status != wantStatus || res.answer.Reason != wantReason || res.answer.Password != "" || res.answer.PrivateKey != "" {
		t.Errorf("stale handout returned status %d, want %d without a credential", res.status, wantStatus)
	}
	entries, known, err := repository.ReadRunSecretRecord(t.Context(), b.db, ring, b.orgA, b.run.ID, "plan")
	if err != nil || !known || len(entries) != 0 {
		t.Fatal("the stale handout changed the known-empty record")
	}
	if wantStatus == http.StatusNotFound {
		return
	}

	b.handler.tokenMinter = b.minter
	code, answer := b.ask(t, "https", "github.com", "acme/modules")
	if code != http.StatusOK || answer.Name != wantName || answer.Password == "" || answer.Password == minter.value ||
		change == "replacement" && answer.Password != replacementValue {
		t.Fatalf("retry did not get a fresh credential, status %d", code)
	}
	entries, known, err = repository.ReadRunSecretRecord(t.Context(), b.db, ring, b.orgA, b.run.ID, "plan")
	if err != nil || !known || !slices.Equal(entries, []repository.JobSecretEntry{{Name: wantName, Value: answer.Password, Class: repository.JobSecret}}) {
		t.Fatal("the record did not keep just the fresh credential")
	}
}

func TestBrokerRecordsHandedOutCredentials(t *testing.T) {
	b := setupBrokerFixture(t)
	ring := artifactTestKeyring(t)
	b.handler.cryptoService = ring
	grant := func(kind, host, value string) {
		t.Helper()
		cred := b.credential(t, b.orgA, kind, host, "acme", value)
		if err := b.repo.GrantWorkspaces(t.Context(), cred.ID, []string{b.runWS.ID}); err != nil {
			t.Fatal("granting the fixture credential")
		}
	}
	grant(models.GitCredentialKindHTTPSToken, "git.example.com", "https-fixture-secret")
	grant(models.GitCredentialKindSSHKey, "ssh.example.com", "ssh-fixture-private-key")
	grant(models.GitCredentialKindGitHubApp, "github.com", "")
	grant(models.GitCredentialKindHTTPSToken, "failure.example.com", "failed-fixture-secret")
	read := func() ([]repository.JobSecretEntry, bool) {
		t.Helper()
		entries, known, err := repository.ReadRunSecretRecord(t.Context(), b.db, ring, b.orgA, b.run.ID, "plan")
		if err != nil {
			t.Fatal("reading the Git handout record")
		}
		return entries, known
	}

	if code, answer := b.ask(t, "https", "git.example.com", "acme/modules"); code != http.StatusOK || answer.Password != "https-fixture-secret" {
		t.Fatalf("Git handout for an older claim, status %d", code)
	}
	if entries, known := read(); known || entries != nil {
		t.Fatal("the Git broker made a partial record for an older claim")
	}

	sealed, err := ring.Encrypt("[]")
	if err != nil {
		t.Fatal("sealing the known-empty fixture")
	}
	row := models.JobSecretRecord{RunID: &b.run.ID, Phase: "plan", Entries: sealed}
	if err := b.db.Create(&row).Error; err != nil {
		t.Fatal("creating the known-empty phase record")
	}
	type result struct {
		status int
		answer runnercontract.GitCredentialAnswer
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for _, target := range []struct{ protocol, host string }{{"https", "git.example.com"}, {"ssh", "ssh.example.com"}} {
		go func() {
			<-start
			code, answer := b.ask(t, target.protocol, target.host, "acme/modules")
			done <- result{code, answer}
		}()
	}
	close(start)
	pass := []string{}
	for range 2 {
		res := <-done
		if res.status != http.StatusOK {
			t.Fatalf("parallel Git handout, status %d", res.status)
		}
		pass = append(pass, res.answer.Password+res.answer.PrivateKey)
	}
	if code, answer := b.ask(t, "https", "github.com", "acme/modules"); code != http.StatusOK {
		t.Fatalf("GitHub App handout, status %d", code)
	} else {
		pass = append(pass, answer.Password)
	}
	entries, known := read()
	if !known || len(entries) != len(pass) {
		t.Fatal("the record did not keep all three Git credentials")
	}
	for _, secret := range pass {
		if secret == "" || !slices.ContainsFunc(entries, func(entry repository.JobSecretEntry) bool {
			return entry.Class == repository.JobSecret && entry.Value == secret
		}) {
			t.Fatal("a Git credential was served without recording it")
		}
	}

	callback := b.db.Callback().Update()
	name := "refuse-git-record-" + uuid.NewString()
	seen := false
	if err := callback.Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "job_secret_records" {
			seen = true
			_ = tx.AddError(errors.New("injecting a Git record write failure"))
		}
	}); err != nil {
		t.Fatal("registering the Git write failure")
	}
	code, answer := b.ask(t, "https", "failure.example.com", "acme/modules")
	if err := callback.Remove(name); err != nil {
		t.Fatal("removing the Git write failure")
	}
	if !seen || code != http.StatusServiceUnavailable || answer.Password != "" || answer.PrivateKey != "" {
		t.Errorf("a failed Git record write was not safely retryable, status %d", code)
	}

	minter := blockedGitRecordMinter{entered: make(chan struct{}), proceed: make(chan struct{}), value: "late-minted-fixture"}
	b.handler.tokenMinter = minter
	go func() {
		code, answer := b.ask(t, "https", "github.com", "acme/modules")
		done <- result{code, answer}
	}()
	select {
	case <-minter.entered:
	case res := <-done:
		t.Fatalf("the credential request did not reach the minter, status %d", res.status)
	case <-t.Context().Done():
		t.Fatal("the credential request did not reach the minter")
	}
	err = b.db.Model(b.run).UpdateColumn("status", models.RunStatusPlanned).Error
	close(minter.proceed)
	if err != nil {
		t.Fatal("ending the claiming phase")
	}
	res := <-done
	if res.status != http.StatusForbidden || res.answer.Password != "" {
		t.Errorf("a request served a credential after the phase ended, status %d", res.status)
	}
	if after, known := read(); !known || !slices.Equal(after, entries) {
		t.Error("a refused Git handout changed the record")
	}
}
