// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
)

// The Source view reads the playbook the job runs, also when its path goes through a link.
func TestArchiveFile_FollowsTheSnapshotsLinks(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for link, target := range map[string]string{"site.yml": "plays/web.yml", "linked": "plays", "out.yml": "../web.yml", "loop": "loop"} {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: link, Linkname: target}); err != nil {
			t.Fatal(err)
		}
	}
	for name, size := range map[string]int{"plays/web.yml": 3, "plays/big.yml": maxSnapshotFileBytes + 1} {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(size)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(bytes.Repeat([]byte("x"), size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plays/web.yml", "/plays/web.yml", "site.yml", "linked/web.yml"} {
		if got, err := archiveFile(buf.Bytes(), name); err != nil || string(got) != "xxx" {
			t.Errorf("%s = %q, %v; want the playbook", name, got, err)
		}
	}
	for _, name := range []string{"out.yml", "loop", "linked", "none.yml"} {
		if got, err := archiveFile(buf.Bytes(), name); err == nil {
			t.Errorf("%s = %q, want an error", name, got)
		}
	}
	if _, err := archiveFile(buf.Bytes(), "linked/big.yml"); !errors.Is(err, errSnapshotFileTooLarge) {
		t.Errorf("a file over the limit: %v, want errSnapshotFileTooLarge", err)
	}
}

// largeSnapshot is a small archive that unpacks to more than the Source view reads, with a one-line
// site.yml before or after its data.
func largeSnapshot(t *testing.T, playbookFirst bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	playbook := func() {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "site.yml", Mode: 0o644, Size: 3}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("xxx")); err != nil {
			t.Fatal(err)
		}
	}
	if playbookFirst {
		playbook()
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "data", Mode: 0o644, Size: cachedesc.MaxSnapshotBytes}); err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 1<<20)
	for range cachedesc.MaxSnapshotBytes / len(zeros) {
		if _, err := tw.Write(zeros); err != nil {
			t.Fatal(err)
		}
	}
	if !playbookFirst {
		playbook()
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A small archive can unpack to very much. The Source view stops reading at a bound.
func TestArchiveFile_StopsAtTheUnpackedLimit(t *testing.T) {
	if _, err := archiveFile(largeSnapshot(t, false), "site.yml"); !errors.Is(err, cachedesc.ErrSnapshotTooLarge) {
		t.Errorf("a snapshot over the limit: %v, want cachedesc.ErrSnapshotTooLarge", err)
	}
}

// What the rest of the repository unpacks to does not matter once the playbook is read.
func TestArchiveFile_StopsOnceTheFileIsFound(t *testing.T) {
	if got, err := archiveFile(largeSnapshot(t, true), "site.yml"); err != nil || string(got) != "xxx" {
		t.Errorf("a playbook before the limit = %q, %v; want its content", got, err)
	}
}
