// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
)

// gzipped is one gzip member holding data.
func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	if _, err := zipped.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// tarOf is an uncompressed tar of the headers, each file filled to its size.
func tarOf(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var out bytes.Buffer
	archive := tar.NewWriter(&out)
	for _, header := range headers {
		header.Mode = 0o600
		if err := archive.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(make([]byte, header.Size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func file(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeReg, Size: 2} }

func directory(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeDir} }

func symlink(name string) tar.Header {
	return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: "main.tf"}
}

// What extraction would refuse at the plan is refused at the upload, and nothing may follow the
// archive in its compressed stream.
func TestCheckPreparedArchive(t *testing.T) {
	limits := executor.ExtractLimits
	executor.ExtractLimits.PerFile = 1 << 20
	t.Cleanup(func() { executor.ExtractLimits = limits })

	plain := tarOf(t, directory("./"), directory("stacks/"), file("stacks/main.tf"))
	valid := gzipped(t, plain)
	padded := gzipped(t, append(bytes.Clone(plain), make([]byte, 10<<10)...))
	for name, tc := range map[string]struct {
		archive []byte
		want    string
	}{
		"a tree":                    {archive: valid},
		"a tree padded to a record": {archive: padded},
		"a link beside files":       {archive: gzipped(t, tarOf(t, file("main.tf"), symlink("link.tf")))},
		"a long tail after the end": {archive: gzipped(t, append(bytes.Clone(plain), make([]byte, 1<<20)...)), want: "behind the archive"},
		"data after the end":        {archive: gzipped(t, append(bytes.Clone(plain), 'x')), want: "behind the archive"},
		"a second gzip member":      {archive: append(bytes.Clone(valid), gzipped(t, []byte("more"))...), want: "behind the archive"},
		"bytes after the stream":    {archive: append(bytes.Clone(valid), "more"...), want: "behind the archive"},
		"a stream without its end":  {archive: valid[:len(valid)-4], want: "reading the prepared archive"},
		"a file over its limit":     {archive: gzipped(t, tarOf(t, tar.Header{Name: "big", Typeflag: tar.TypeReg, Size: 1<<20 + 1})), want: "per-file limit"},
		"a parent in a name":        {archive: gzipped(t, tarOf(t, file("a/../stacks/x"))), want: "parent path"},
		"a name outside":            {archive: gzipped(t, tarOf(t, file("../x"))), want: "invalid file path"},
		"a hard link":               {archive: gzipped(t, tarOf(t, file("a"), tar.Header{Name: "b", Typeflag: tar.TypeLink, Linkname: "a"})), want: "hard link"},
		"an entry below a link":     {archive: gzipped(t, tarOf(t, symlink("stacks"), file("stacks/x"))), want: "symbolic link"},
		"a link over a directory":   {archive: gzipped(t, tarOf(t, file("stacks/x"), symlink("stacks"))), want: "replaces another"},
		"a file over a directory":   {archive: gzipped(t, tarOf(t, file("stacks/x"), file("stacks"))), want: "replaces another"},
		"a file over a file":        {archive: gzipped(t, tarOf(t, file("x"), file("./x"))), want: "replaces another"},
		"an entry below a file":     {archive: gzipped(t, tarOf(t, file("stacks"), file("stacks/x"))), want: "below a file"},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkPreparedArchive(t.Context(), bytes.NewReader(tc.archive), int64(len(tc.archive)), nil)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("%v, want %q", err, tc.want)
			}
		})
	}

	t.Run("a long name", func(t *testing.T) {
		for _, name := range []string{strings.Repeat("a", 5000), strings.Repeat("a/", 300) + "x"} {
			archive := gzipped(t, tarOf(t, file(name)))
			err := checkPreparedArchive(t.Context(), bytes.NewReader(archive), int64(len(archive)), nil)
			if err == nil || !strings.Contains(err.Error(), "entry name") {
				t.Errorf("%d bytes: %v", len(name), err)
			}
		}
	})

	// What is remembered of the names to judge the next one is bounded, in number and in bytes.
	t.Run("many directories", func(t *testing.T) {
		deep := []tar.Header{}
		for i := range 10 {
			deep = append(deep, file(fmt.Sprintf("d%d/a/b/c/d/x", i)))
		}
		archive := gzipped(t, tarOf(t, deep...))
		check := func() error {
			return checkPreparedArchive(t.Context(), bytes.NewReader(archive), int64(len(archive)), nil)
		}
		if err := check(); err != nil {
			t.Fatal(err)
		}
		kept, entries := preparedArchiveLimits, executor.ExtractLimits.Entries
		t.Cleanup(func() { preparedArchiveLimits, executor.ExtractLimits.Entries = kept, entries })
		executor.ExtractLimits.Entries = 10
		if err := check(); err == nil || !strings.Contains(err.Error(), "too many directories") {
			t.Errorf("by number: %v", err)
		}
		executor.ExtractLimits.Entries = entries
		preparedArchiveLimits.NameBytes = 100
		if err := check(); err == nil || !strings.Contains(err.Error(), "too many directories") {
			t.Errorf("by bytes: %v", err)
		}
	})

	t.Run("a caller that is gone", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := checkPreparedArchive(ctx, bytes.NewReader(valid), int64(len(valid)), nil)
		if err == nil || !strings.Contains(err.Error(), context.Canceled.Error()) {
			t.Errorf("%v, want the unpacking to stop", err)
		}
	})
}

func TestCheckPreparedArchiveRejectsOversizeBeforeReadingFile(t *testing.T) {
	floor := preparedArchiveLimits.Floor
	t.Cleanup(func() { preparedArchiveLimits.Floor = floor })
	preparedArchiveLimits.Floor = 1 << 20

	var header bytes.Buffer
	archive := tar.NewWriter(&header)
	if err := archive.WriteHeader(&tar.Header{
		Name: "main.tf", Mode: 0o600, Size: 2 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	// The body is missing, so reading it would mask the size refusal with a truncation error.
	compressed := gzipped(t, header.Bytes())
	err := checkPreparedArchive(t.Context(), bytes.NewReader(compressed), int64(len(compressed)), nil)
	if err == nil || !strings.Contains(err.Error(), "unpack to more than") {
		t.Fatalf("%v, want the unpacked size limit from the header", err)
	}
}

// A spool file has no name, so none stays behind a process that is killed.
func TestSnapshotSpoolIsUnlinked(t *testing.T) {
	spool, size, err := spoolSnapshot(strings.NewReader("abc"))
	defer closeSpool(spool)
	if err != nil || size != 3 {
		t.Fatal(size, err)
	}
	if _, err := os.Stat(spool.Name()); !os.IsNotExist(err) {
		t.Errorf("the spool file %s has a name: %v", spool.Name(), err)
	}
	data := make([]byte, 3)
	if _, err := spool.ReadAt(data, 0); err != nil || string(data) != "abc" {
		t.Errorf("read %q, %v", data, err)
	}
}
