// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyrotation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/michielvha/stackweaver/core/crypto"
	"gorm.io/gorm"
)

// objectFiles are the two temporary files of an object pass. They hold sealed objects, never
// plaintext, and are used again for every object.
type objectFiles struct {
	dir             string
	earlier, sealed *objectFile
}

// newObjectFiles creates the files in a folder of their own. The folder is named after the
// installation: only one pass runs per installation, so a folder that is already there is what a
// killed pass left behind.
func newObjectFiles(ctx context.Context, db *gorm.DB) (*objectFiles, error) {
	var identity string
	if err := db.WithContext(ctx).Raw(`SELECT concat_ws('|', current_database(), inet_server_addr(), inet_server_port(),
		(SELECT check_value FROM encryption_keys ORDER BY seq LIMIT 1))`).Scan(&identity).Error; err != nil {
		return nil, fmt.Errorf("naming the temporary folder: %w", sanitized(ctx, err))
	}
	sum := sha256.Sum256([]byte(identity))
	files := &objectFiles{dir: filepath.Join(os.TempDir(), "stackweaver-keys-"+hex.EncodeToString(sum[:8]))}
	if err := os.RemoveAll(files.dir); err != nil {
		return nil, fmt.Errorf("removing the files of an earlier pass: %w", err)
	}
	// Mkdir and O_EXCL refuse anything that somebody else puts at these names in a shared folder.
	if err := os.Mkdir(files.dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the temporary folder: %w", err)
	}
	for name, file := range map[string]**objectFile{"earlier": &files.earlier, "sealed": &files.sealed} {
		created, err := os.OpenFile(filepath.Join(files.dir, name), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a fixed name in the pass's own folder
		if err != nil {
			files.remove()
			return nil, fmt.Errorf("creating a temporary file: %w", err)
		}
		*file = &objectFile{File: created}
	}
	return files, nil
}

func (f *objectFiles) remove() {
	for _, file := range []*objectFile{f.earlier, f.sealed} {
		if file != nil {
			_ = file.Close()
		}
	}
	_ = os.RemoveAll(f.dir)
}

type objectFile struct{ *os.File }

func (f *objectFile) reset() error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	return f.rewind()
}

func (f *objectFile) rewind() error {
	_, err := f.Seek(0, io.SeekStart)
	return err
}

// head returns the start of the file, enough to read the key ID of an envelope, and rewinds it.
func (f *objectFile) head() (string, error) {
	start := make([]byte, crypto.EnvelopeOverhead+1)
	n, err := f.ReadAt(start, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return string(start[:n]), f.rewind()
}

func (f *objectFile) digest() ([]byte, error) {
	if err := f.rewind(); err != nil {
		return nil, err
	}
	sum := sha256.New()
	_, err := io.Copy(sum, f.File)
	return sum.Sum(nil), err
}

// put runs an upload of the whole file. The storage client gets a reader of its own: it may close a
// body, and it reads one twice.
func (f *objectFile) put(upload func(body io.ReadSeeker, size int64) error) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return upload(io.NewSectionReader(f, 0, info.Size()), info.Size())
}
