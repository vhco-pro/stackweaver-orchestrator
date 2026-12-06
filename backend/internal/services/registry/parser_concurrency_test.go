// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package registry

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// writeModule writes a small module with one input, one output and one resource into dir.
func writeModule(t *testing.T, dir, input string) {
	t.Helper()
	files := map[string]string{
		"variables.tf": "variable \"" + input + "\" {\n  type = string\n}\n",
		"outputs.tf":   "output \"id\" {\n  value = aws_s3_bucket.this.id\n}\n",
		"main.tf":      "resource \"aws_s3_bucket\" \"this\" {\n  bucket = var." + input + "\n}\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// One parser serves every module publication of the API, and publications run concurrently. Run
// with -race: parses that share state fail here.
func TestModuleParser_ConcurrentParsesShareNothing(t *testing.T) {
	parser := NewModuleParser()
	dirs := make([]string, 8)
	for i := range dirs {
		dirs[i] = t.TempDir()
		writeModule(t, dirs[i], "bucket_name")
	}
	var wg sync.WaitGroup
	for _, dir := range dirs {
		wg.Go(func() {
			for range 20 {
				metadata, err := parser.ParseModule(dir)
				if err != nil {
					t.Errorf("parsing %s: %v", dir, err)
					return
				}
				if len(metadata.Inputs) != 1 || metadata.Inputs[0].Name != "bucket_name" {
					t.Errorf("parsing %s gave inputs %+v", dir, metadata.Inputs)
					return
				}
			}
		})
	}
	wg.Wait()
}

// A later publication that parses a file at a path an earlier one used reads that file again,
// rather than the earlier parse.
func TestModuleParser_ParsesAReusedPathAgain(t *testing.T) {
	parser := NewModuleParser()
	dir := t.TempDir()
	writeModule(t, dir, "first_name")
	if _, err := parser.ParseModule(dir); err != nil {
		t.Fatal(err)
	}
	writeModule(t, dir, "second_name")
	metadata, err := parser.ParseModule(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(metadata.Inputs) != 1 || metadata.Inputs[0].Name != "second_name" {
		t.Errorf("the second parse of a rewritten module gave inputs %+v, want second_name", metadata.Inputs)
	}
}
