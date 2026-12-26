// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job's type reaches ansible-playbook (#1376): the artifacts the API serves for a stored job
// carry its type, and the executor that reads them runs a check job with --check and a syntax job
// with --syntax-check, and diff mode adds -D. The runner rework dropped the type on the way, so a
// check job ran the play for real. This test joins the real artifacts endpoint to the real
// executor; only the Ansible programs are stubs, and ansible-playbook records its arguments.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under a
// unique name and removed by primary key (see setupAgentPrepFixture). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestRunnerJobType'

//go:build integration

package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec"
	"github.com/michielvha/stackweaver/core/models"
)

// argsStub is an ansible-playbook that records its arguments beside itself and succeeds.
const argsStub = `#!/bin/sh
echo "$@" > "$(dirname "$0")/args"
echo "stub play ok"
`

// noConfigStub is an ansible-config that says the job's ansible.cfg sets nothing.
const noConfigStub = `#!/bin/sh
echo "[]"
`

// playbookTarball is a gzip-compressed tarball holding site.yml, the shape of a playbook snapshot.
func playbookTarball(t *testing.T) []byte {
	t.Helper()
	content := []byte("- hosts: all\n  tasks: []\n")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "site.yml", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRunnerJobType_ReachesAnsiblePlaybook(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	api := f.artifactsRouter(store)

	stubDir := t.TempDir()
	for name, script := range map[string]string{"ansible-playbook": argsStub, "ansible-config": noConfigStub} {
		if err := os.WriteFile(filepath.Join(stubDir, name), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// The control plane the executor talks to: the job's artifacts and snapshot come from the real
	// handler, authenticated as runner a1; what the run reports back is accepted and dropped.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifacts"), strings.HasSuffix(r.URL.Path, "/playbook-snapshot"):
			r.Header.Set("X-Test-Key", "a1")
			api.ServeHTTP(w, r)
		case strings.HasSuffix(r.URL.Path, "/status"):
			_, _ = w.Write([]byte(`{"status":"running"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)

	capturedAt := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached, cachedAt: &capturedAt, commit: "0123456789abcdef0123456789abcdef01234567"})
	f.publishFixtureSnapshot(t, pb, store, playbookTarball(t))

	cases := []struct {
		name    string
		jobType models.AnsibleJobType
		diff    bool
		want    []string
		absent  []string
	}{
		{name: "check", jobType: models.AnsibleJobTypeCheck, want: []string{"--check"}, absent: []string{"--syntax-check", "-D"}},
		{name: "check with diff mode", jobType: models.AnsibleJobTypeCheck, diff: true, want: []string{"--check", "-D"}, absent: []string{"--syntax-check"}},
		{name: "syntax", jobType: models.AnsibleJobTypeSyntax, want: []string{"--syntax-check"}, absent: []string{"--check"}},
		{name: "run", jobType: models.AnsibleJobTypeRun, absent: []string{"--check", "--syntax-check", "-D"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(filepath.Join(stubDir, "args"))
			job := f.seedSnapshotJob(t, pb, f.runnerA1)
			if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Updates(map[string]any{"job_type": tc.jobType, "diff_mode": tc.diff}).Error; err != nil {
				t.Fatal(err)
			}

			client := executor.NewClient(srv.URL, "runner-token", f.runnerA1.ID.String())
			res := ansibleexec.Execute(t.Context(), client, ansibleexec.Job{ID: job.ID.String()}, ansibleexec.Options{WorkRoot: t.TempDir(), StatusInterval: 50 * time.Millisecond})
			if res.Status != "completed" {
				t.Fatalf("the job ended %+v, want completed", res)
			}
			raw, err := os.ReadFile(filepath.Join(stubDir, "args")) //nolint:gosec // G304: the stub's record in the test's own temp dir
			if err != nil {
				t.Fatalf("ansible-playbook never ran: %v", err)
			}
			args := strings.Fields(string(raw))
			for _, flag := range tc.want {
				if !slices.Contains(args, flag) {
					t.Errorf("ansible-playbook ran with %q, want %s", args, flag)
				}
			}
			for _, flag := range tc.absent {
				if slices.Contains(args, flag) {
					t.Errorf("ansible-playbook ran with %q, want no %s", args, flag)
				}
			}
		})
	}
}
