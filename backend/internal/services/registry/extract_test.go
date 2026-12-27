// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func archiveOf(t *testing.T, headers ...tar.Header) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, h.Size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes())
}

func files(n int, size int64) []tar.Header {
	headers := make([]tar.Header, n)
	for i := range headers {
		headers[i] = tar.Header{Name: fmt.Sprintf("f%d.tf", i), Typeflag: tar.TypeReg, Size: size}
	}
	return headers
}

func TestExtractTarballRefusesLinks(t *testing.T) {
	const entry = "modules/a/vars.tf"
	for _, tt := range []struct {
		name   string
		kind   byte
		target string
	}{
		{"symbolic link", tar.TypeSymlink, "../../vars.tf"},
		{"hard link", tar.TypeLink, "vars.tf"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := &ModulePublisher{limits: defaultArchiveLimits}
			err := p.extractTarball(archiveOf(t,
				tar.Header{Name: "vars.tf", Typeflag: tar.TypeReg},
				tar.Header{Name: "./" + entry, Typeflag: tt.kind, Linkname: tt.target},
			), t.TempDir())
			if err == nil || !strings.Contains(err.Error(), entry) || !strings.Contains(err.Error(), tt.name) {
				t.Errorf("extractTarball() = %v, want an error naming the %s at %s", err, tt.name, entry)
			}
		})
	}
}

func TestExtractTarballSkipsUnpublishedLinks(t *testing.T) {
	const provider = ".terraform/providers/registry.example.com/example/test/1.0.0/linux_amd64"
	const hiddenFile = "modules/a/.settings.tf"
	headers := []tar.Header{
		{Name: "./" + provider, Typeflag: tar.TypeSymlink, Linkname: "/plugin-cache/linux_amd64"},
		{Name: hiddenFile, Typeflag: tar.TypeLink, Linkname: "main.tf"},
		{Name: "terraform.tfstate", Typeflag: tar.TypeSymlink, Linkname: "../state/terraform.tfstate"},
		{Name: "custom.terraform.lock.hcl", Typeflag: tar.TypeLink, Linkname: "main.tf"},
		{Name: "main.tf", Typeflag: tar.TypeReg},
	}
	p := &ModulePublisher{limits: defaultArchiveLimits}
	p.limits.entries = len(headers)
	dir := t.TempDir()
	if err := p.extractTarball(archiveOf(t, headers...), dir); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "main.tf" {
		t.Errorf("extracted entries = %v, %v; want only main.tf", entries, err)
	}
	p.limits.entries--
	if err := p.extractTarball(archiveOf(t, headers...), t.TempDir()); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("extracting over the entry limit: %v, want ErrArchiveTooLarge", err)
	}
}

// An archive that unpacks past a limit is refused, not cut short, and what reached the disk stays
// within the limit.
func TestExtractTarballRefusesAnArchivePastItsLimits(t *testing.T) {
	limits := archiveLimits{entries: 10, fileBytes: 1 << 20, totalBytes: 3 << 20}
	for name, tc := range map[string]struct {
		headers []tar.Header
		refused bool
	}{
		"within the limits":     {files(2, 1<<20), false},
		"a file at the limit":   {files(1, 1<<20), false},
		"a file over the limit": {files(1, 1<<20+1), true},
		"many files":            {files(30, 1<<20), true},
		"many empty files":      {files(11, 0), true},
		"many directories": {func() (h []tar.Header) {
			for i := range 11 {
				h = append(h, tar.Header{Name: fmt.Sprintf("d%d/", i), Typeflag: tar.TypeDir})
			}
			return h
		}(), true},
		"entries never written": {func() (h []tar.Header) {
			for i := range 11 {
				h = append(h, tar.Header{Name: fmt.Sprintf("l%d", i), Typeflag: tar.TypeSymlink, Linkname: "x"})
			}
			return h
		}(), true},
		"directories no entry names": {[]tar.Header{{Name: "a/b/c/d/e/f/g/h/i/j/k.tf", Typeflag: tar.TypeReg}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := &ModulePublisher{limits: limits}
			err := p.extractTarball(archiveOf(t, tc.headers...), dir)
			if refused := errors.Is(err, ErrArchiveTooLarge); refused != tc.refused || (err != nil) != tc.refused {
				t.Fatalf("error %v, want refused %t", err, tc.refused)
			}
			var held int64
			if err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				info, err := d.Info()
				held += info.Size()
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if held > limits.totalBytes {
				t.Errorf("%d bytes were unpacked, over the limit of %d", held, limits.totalBytes)
			}
		})
	}
}

// Parsing takes hundreds of times a file's size in memory, so the source the parser reads has a
// limit of its own. A file the parser never opens does not count towards it.
func TestPublishRefusesMoreSourceThanItParses(t *testing.T) {
	const limit, fileLimit = 1000, 700
	for name, tc := range map[string]struct {
		files   map[string]int
		refused bool
	}{
		"at the limit":            {map[string]int{"main.tf": 700, "README.md": 300}, false},
		"a file over its limit":   {map[string]int{"main.tf": 701}, true},
		"a hidden file":           {map[string]int{"main.tf": 10, ".hidden.tf": 5000}, false},
		"one large file":          {map[string]int{"main.tf": 1001}, true},
		"several files":           {map[string]int{"main.tf": 600, "outputs.tf": 401}, true},
		"a large readme":          {map[string]int{"README.md": 1001}, true},
		"a file it does not open": {map[string]int{"main.tf": 10, "lambda.zip": 5000}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, size := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, file), bytes.Repeat([]byte("\n"), size), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := (&ModulePublisher{limits: archiveLimits{sourceBytes: limit, sourceFileBytes: fileLimit}}).checkSource(dir)
			if refused := errors.Is(err, ErrArchiveTooLarge); refused != tc.refused || (err != nil) != tc.refused {
				t.Errorf("error %v, want refused %t", err, tc.refused)
			}
		})
	}
}

// sparseArchive holds n files that are all hole: each takes 2 KiB in the archive and size bytes once
// it is read. The tar writer cannot write one.
func sparseArchive(t *testing.T, n int, size int64) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	block := func(name string, kind byte, content string) {
		header := make([]byte, 512)
		copy(header, name)
		copy(header[100:], "0000644\x000000000\x000000000\x00")
		copy(header[124:], fmt.Sprintf("%011o\x00%011o\x00        ", len(content), 0))
		header[156] = kind
		copy(header[257:], "ustar\x0000")
		sum := 0
		for _, b := range header {
			sum += int(b)
		}
		copy(header[148:], fmt.Sprintf("%06o\x00 ", sum))
		padded := make([]byte, (len(content)+511)/512*512)
		copy(padded, content)
		if _, err := gz.Write(append(header, padded...)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range n {
		var records string
		for _, record := range []string{
			"GNU.sparse.major=1", "GNU.sparse.minor=0",
			fmt.Sprintf("GNU.sparse.name=f%d.bin", i), fmt.Sprintf("GNU.sparse.realsize=%d", size),
		} {
			records += fmt.Sprintf("%d %s\n", len(record)+4, record) // two digits, a space and a newline
		}
		block("pax", tar.TypeXHeader, records)
		block("sparse", tar.TypeReg, "0\n"+strings.Repeat("\x00", 510))
	}
	if _, err := gz.Write(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes())
}

// The total counts what the files hold on disk, which for a sparse file is more than the archive does.
func TestExtractTarballCountsSparseFilesAtTheirSize(t *testing.T) {
	p := &ModulePublisher{limits: archiveLimits{entries: 10, fileBytes: 1 << 20, totalBytes: 3 << 20}}
	if err := p.extractTarball(sparseArchive(t, 2, 1<<20), t.TempDir()); err != nil {
		t.Errorf("within the limits: %v", err)
	}
	if err := p.extractTarball(sparseArchive(t, 4, 1<<20), t.TempDir()); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("over the total: error %v, want ErrArchiveTooLarge", err)
	}
}

// The publisher can read and remove everything it extracted, whatever modes the archive gave.
func TestExtractTarballKeepsAccessToWhatItExtracted(t *testing.T) {
	dir := t.TempDir()
	p := &ModulePublisher{limits: defaultArchiveLimits}
	if err := p.extractTarball(archiveOf(t,
		tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o100},
		tar.Header{Name: "d/run.sh", Typeflag: tar.TypeReg, Mode: 0o111},
	), dir); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]fs.FileMode{"d": 0o700, "d/run.sh": 0o711} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", name, got, want)
		}
	}
}

// The whole upload is read: what follows the archive counts towards the total, and damage anywhere in
// it is noticed.
func TestExtractTarballReadsToTheEnd(t *testing.T) {
	p := &ModulePublisher{limits: archiveLimits{entries: 10, fileBytes: 1 << 20, totalBytes: 1 << 20}}
	pack := func(after int) []byte {
		plain, err := gzip.NewReader(archiveOf(t, tar.Header{Name: "main.tf", Typeflag: tar.TypeReg, Size: 10}))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := io.Copy(gz, plain); err != nil { //nolint:gosec // G110: the archive is made above
			t.Fatal(err)
		}
		if _, err := gz.Write(make([]byte, after)); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	if err := p.extractTarball(bytes.NewReader(pack(1000)), t.TempDir()); err != nil {
		t.Errorf("a padded archive: %v", err)
	}
	if err := p.extractTarball(bytes.NewReader(pack(2<<20)), t.TempDir()); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("content after the archive: error %v, want ErrArchiveTooLarge", err)
	}
	damaged := pack(0)
	damaged[len(damaged)-5] ^= 1 // in the checksum
	if err := p.extractTarball(bytes.NewReader(damaged), t.TempDir()); !errors.Is(err, gzip.ErrChecksum) {
		t.Errorf("a damaged archive: error %v, want gzip.ErrChecksum", err)
	}
}

// A name cannot be both a file and a directory.
func TestExtractTarballRefusesADirectoryOverAFile(t *testing.T) {
	p := &ModulePublisher{limits: defaultArchiveLimits}
	dir := tar.Header{Name: "a/", Typeflag: tar.TypeDir}
	if err := p.extractTarball(archiveOf(t, dir, dir), t.TempDir()); err != nil {
		t.Errorf("a repeated directory: %v", err)
	}
	if err := p.extractTarball(archiveOf(t, tar.Header{Name: "a", Typeflag: tar.TypeReg}, dir), t.TempDir()); err == nil {
		t.Error("a directory took the name of a file")
	}
}

// Closing the archive writes its end, so an error there means an archive that is cut short.
func TestCreateTarballReportsAnArchiveItCouldNotFinish(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# small\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&ModulePublisher{}).createTarball(dir, "/dev/full"); err == nil {
		t.Error("no error for an archive written to a full disk")
	}
}

// What a version lists about its module is loaded with the version, so it has a limit of its own.
func TestPublishRefusesTooMuchMetadata(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"network", "storage"} {
		if err := os.MkdirAll(filepath.Join(dir, "modules", name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "modules", name, "main.tf"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "a" "b" {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	size := len(`[][][][{"name":"b","type":"a"}]`) +
		len(`[{"empty":false,"path":"modules/network","readme":""},{"empty":false,"path":"modules/storage","readme":""}]`)
	for limit, refused := range map[int]bool{size: false, size - 1: true} {
		p := NewModulePublisher(nil, nil, nil, nil, nil)
		p.limits.metadataBytes = limit
		if _, err := p.readModule(t.Context(), dir); errors.Is(err, ErrArchiveTooLarge) != refused || (err != nil) != refused {
			t.Errorf("limit %d: error %v, want refused %t", limit, err, refused)
		}
	}
}

// Long submodule paths are refused while they are collected, before a list of them is built.
func TestParseModuleBoundsTheSubmodulePaths(t *testing.T) {
	dir := t.TempDir()
	deep := filepath.Join(dir, "modules", strings.Repeat(strings.Repeat("d", 250)+"/", 8))
	for i := range 600 { // 2 KiB each
		submodule := filepath.Join(deep, strconv.Itoa(i))
		if err := os.MkdirAll(submodule, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(submodule, "main.tf"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewModuleParser().ParseModule(dir); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("parsing answered %v, want %v", err, ErrArchiveTooLarge)
	}
}

type countedValue struct{ encoded *int }

func (v countedValue) MarshalJSON() ([]byte, error) {
	*v.encoded++
	return []byte(`"0123456789"`), nil
}

// A list over the limit is refused at the entry that passes it, not once all of it is encoded.
func TestEncodeListStopsAtItsLimit(t *testing.T) {
	encoded := 0
	list := make([]map[string]any, 1000)
	for i := range list {
		list[i] = map[string]any{"name": countedValue{&encoded}}
	}
	if _, err := encodeList(list, 100); !errors.Is(err, ErrArchiveTooLarge) || encoded > 5 {
		t.Errorf("answered %v after %d entries", err, encoded)
	}
	want, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := encodeList(list, len(want)); err != nil || !bytes.Equal(got, want) {
		t.Errorf("a list of exactly the limit: %d bytes, %v", len(got), err)
	}
}

// A publish whose request ended does not wait for its turn to parse, and does not take one.
func TestAnAbandonedPublishIsNotParsed(t *testing.T) {
	p := NewModulePublisher(nil, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for name, busy := range map[string]bool{"while another module is parsed": true, "with the parser free": false} {
		if busy {
			p.reading <- struct{}{}
		}
		if _, err := p.readModule(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v, want the end of the request", name, err)
		}
		if busy {
			<-p.reading
		}
	}
	if _, err := p.readModule(t.Context(), t.TempDir()); err != nil {
		t.Errorf("the next publish: %v", err)
	}
}
