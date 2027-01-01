// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// TestRunSecretRecordHandoutSources keeps new users of the run input and token suppliers in view.
// The integration tests exercise the authorization, the commit, and what the successful replies carry.
func TestRunSecretRecordHandoutSources(t *testing.T) {
	want := map[string]map[string]int{
		"runVariablesWithMeta":                  {"prepareTerraformRunArtifacts": 1, "AdmitMutation": 1},
		"GetVariablesWithMetaForStoredRun":      {"runVariablesWithMeta": 1},
		"GetVariablesWithMetaForRun":            {},
		"GetVariablesForRun":                    {},
		"GetEnvironmentVariablesForRun":         {},
		"GetEnvironmentVariablesWithMetaForRun": {"prepareTerraformRunArtifacts": 1, "mutationEnvironment": 1},
		"GenerateToken":                         {"tofuWorkloadIdentityEnv": 1},
		"tofuWorkloadIdentityEnv":               {"prepareTerraformRunArtifacts": 1, "mutationEnvironment": 1},
		"mutationEnvironment":                   {"AdmitMutation": 1},
		"gitCredentialAnswer":                   {"GitCredential": 1},
		"decryptGitSecret":                      {"gitCredentialAnswer": 2},
		"CreateJobRegistryToken":                {"jobRegistryBlock": 1},
		"jobRegistryBlock":                      {"prepareTerraformRunArtifacts": 1},
		"runInputSecretEntries":                 {"prepareTerraformRunArtifacts": 1, "AdmitMutation": 1},
		"AdmitVerifiedRunnerMutation":           {"AdmitMutation": 1},
		"AppendRunSecretRecord":                 {"jobRegistryBlock": 2, "AdmitMutation": 1, "GitCredential": 1},
	}
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range files {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				var callee string
				switch expr := call.Fun.(type) {
				case *ast.SelectorExpr:
					callee = expr.Sel.Name
				case *ast.Ident:
					callee = expr.Name
				}
				if callers, tracked := want[callee]; tracked {
					if callers[fn.Name.Name] <= 0 {
						t.Errorf("%s in %s calls %s outside the recorded handout paths", fn.Name.Name, name, callee)
					} else {
						callers[fn.Name.Name]--
					}
				}
				return true
			})
		}
	}
	for callee, callers := range want {
		for caller, remaining := range callers {
			if remaining != 0 {
				t.Errorf("%s is missing %d call(s) to %s", caller, remaining, callee)
			}
		}
	}
}
