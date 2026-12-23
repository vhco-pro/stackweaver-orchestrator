// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package registry

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func parseFiles(t *testing.T, files map[string]string) (*ModuleMetadata, error) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return NewModuleParser().ParseModule(dir)
}

// The HCL parser recurses, so source that nests without end is refused before it is parsed.
func TestParseModuleRefusesDeepNesting(t *testing.T) {
	const deep = 20_000
	for name, source := range map[string]string{
		"brackets":     "a = " + strings.Repeat("[", deep),
		"objects":      "a = " + strings.Repeat("{a=", deep),
		"blocks":       strings.Repeat("a {\n", deep),
		"operators":    "a = " + strings.Repeat("!", deep) + "true",
		"conditionals": "a = " + strings.Repeat("1?1:", deep) + "1",
		"sums":         "a = (" + strings.Repeat("1+\n", deep) + "1)",
		"commented":    "a = " + strings.Repeat("1+/**/", deep) + "1",
		"object loops": "a = {\nfor k, v in b : k => " + strings.Repeat("1+\n", deep) + "1}",
		"half closed":  "a = \"" + strings.Repeat("%{if a}%{if b}%{endif}", deep) + "\"",
		"mismatched":   "a = " + strings.Repeat("[1}", deep),
		"indexes":      "a = b" + strings.Repeat("[c]", deep),
		"templates":    "a = " + strings.Repeat("\"${", deep),
		"directives":   "a = \"" + strings.Repeat("%{if true}", deep) + "\"",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseFiles(t, map[string]string{"main.tf": source}); err == nil || !strings.Contains(err.Error(), "nest") {
				t.Errorf("error %v, want one about nesting", err)
			}
		})
	}
	long := strings.Repeat("a = [1 + 2, -3, b[0]] # a comment\n", deep) + "c = [" + strings.Repeat("b[0] + 1,\n", deep) + "]\n"
	long += "d = \"" + strings.Repeat("%{if a}b%{else}c%{endif}%{for d in e}${d}%{endfor}", 1000) + "\"\n"
	if _, err := parseFiles(t, map[string]string{"main.tf": long + "resource \"r\" \"n\" {}\n"}); err != nil {
		t.Errorf("a long file that does not nest: %v", err)
	}
}

// Metadata is what the source says: an expression is shown, not evaluated, so it cannot grow.
func TestParseModuleShowsExpressionsAsWritten(t *testing.T) {
	const (
		loop   = `[for a in [1, 2] : [for b in [1, 2] : "text"]]`
		number = `"${1e400}"`
	)
	got, err := parseFiles(t, map[string]string{
		"variables.tf": `
variable "loop" { default = ` + loop + ` }
variable "number" { default = ` + number + ` }
variable "key" { default = { 1e400 = 1 } }
variable "huge" { default = [1e400] }
variable "remainder" { default = 1e400 % 7 }
variable "described" { description = ` + number + ` }
`,
		"outputs.tf": `output "o" { description = "${1e400}" }`,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"loop": loop, "number": number, "key": "{ 1e400 = 1 }", "huge": "[1e400]", "remainder": "1e400 % 7", "described": nil}
	for _, input := range got.Inputs {
		if !reflect.DeepEqual(input.Default, want[input.Name]) {
			t.Errorf("%s: default %.80v, want %v", input.Name, input.Default, want[input.Name])
		}
		if input.Description != "" {
			t.Errorf("%s: description of %d bytes, want none", input.Name, len(input.Description))
		}
	}
	if got.Outputs[0].Description != "" {
		t.Errorf("output description of %d bytes, want none", len(got.Outputs[0].Description))
	}
}

func TestParseModuleReadsConstantDefaults(t *testing.T) {
	got, err := parseFiles(t, map[string]string{"variables.tf": `
variable "v" {
  description = <<-EOT
    Several
    lines
  EOT
  default = {
    443    = "https"
    "a b"  = [1, -2, 1.5, true, null]
    (null_key) = 1
  }
}
variable "constant" {
  default = {
    443   = "https"
    "a b" = [1, -2, 1.5, true, null]
    plain = (60 * 60)
    empty = ""
  }
}
`})
	if err != nil {
		t.Fatal(err)
	}
	if d := got.Inputs[0].Description; d != "Several\nlines\n" {
		t.Errorf("description %q", d)
	}
	want := map[string]any{"443": "https", "a b": []any{int64(1), int64(-2), 1.5, true, nil}, "plain": int64(3600), "empty": ""}
	if d := got.Inputs[1].Default; !reflect.DeepEqual(d, want) {
		t.Errorf("default %#v, want %#v", d, want)
	}
}

// Each level of optional() used to be read twice, so the time doubled with every level.
func TestParseModuleReadsNestedOptionalTypesOnce(t *testing.T) {
	const levels = 40
	source := `variable "v" { type = object(` + strings.Repeat("{a=optional(", levels) + "string" + strings.Repeat(")}", levels) + ") }"
	done := make(chan error, 1)
	go func() {
		_, err := parseFiles(t, map[string]string{"variables.tf": source})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still parsing after 5 seconds")
	}
}

func TestParseModuleReadsProvidersWithAliases(t *testing.T) {
	got, err := parseFiles(t, map[string]string{"versions.tf": `
terraform {
  required_providers {
    aws = {
      source                = "hashicorp/aws"
      version               = ">= 5.0"
      configuration_aliases = [aws.replica]
    }
  }
}
`})
	if err != nil {
		t.Fatal(err)
	}
	if want := []ProviderDependency{{Name: "aws", Source: "hashicorp/aws", Version: ">= 5.0"}}; !reflect.DeepEqual(got.Dependencies, want) {
		t.Errorf("dependencies %+v, want %+v", got.Dependencies, want)
	}
}
