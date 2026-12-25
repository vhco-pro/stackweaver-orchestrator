// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package download

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/gin-gonic/gin"
)

func fetch(t *testing.T, src io.Reader) (string, error) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/", func(c *gin.Context) { Stream(c, "a file", src) })
	server := httptest.NewServer(r)
	defer server.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func TestStream(t *testing.T) {
	if got, err := fetch(t, strings.NewReader("whole")); err != nil || got != "whole" {
		t.Errorf("a whole file: got %q, %v", got, err)
	}
	for name, sent := range map[string]string{"before the first byte": "", "within the first write": "part", "later": strings.Repeat("part", 1<<20)} {
		if got, err := fetch(t, io.MultiReader(strings.NewReader(sent), iotest.ErrReader(io.ErrUnexpectedEOF))); err == nil {
			t.Errorf("storage failed %s: the client took %d bytes for a whole file", name, len(got))
		}
	}
}

// A plain copy to the client ends normally when its source fails, so downloads use Stream, or
// DataFromReader with the size, which announces the length.
func TestDownloadsDoNotCopyToTheClientThemselves(t *testing.T) {
	plainCopy := regexp.MustCompile(`io\.Copy(N|Buffer)?\(c\.Writer|DataFromReader\([^,]+, -1`)
	files := 0
	handlers := os.DirFS("../handlers")
	err := fs.WalkDir(handlers, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files++
		source, err := fs.ReadFile(handlers, path)
		if err != nil {
			return err
		}
		if found := plainCopy.Find(source); found != nil {
			t.Errorf("%s has %q; use download.Stream", path, found)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Errorf("read %d handler files, want all of them", files)
	}
}
