// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package api_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The API process runs no git (#938, owner decisions Q8 and Q9, AC-23). Every clone of a customer
// repository happens in an executor, through a work item whose clone source the API resolves
// within the target's organization; pull-request path filtering reads the changed files from the
// provider's API. Check the Go sources selected for the static Linux API and all its dependencies.
func TestTheAPIRunsNoGit(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatalf("resolving the repository root: %v", err)
	}
	const files = `{{range .GoFiles}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}`
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", files, "./backend/cmd/api")
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	out, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			t.Fatalf("listing API sources: %v\n%s", err, exit.Stderr)
		}
		t.Fatalf("listing API sources: %v", err)
	}

	paths := strings.TrimSpace(string(out))
	if paths == "" {
		t.Fatal("go list returned no API sources")
	}
	var found []string
	for path := range strings.SplitSeq(paths, "\n") {
		if path == "" {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		for _, line := range gitCalls(fset, file) {
			found = append(found, rel+":"+strconv.Itoa(line))
		}
	}
	sort.Strings(found)
	if len(found) > 0 {
		t.Errorf("the API process runs git at %d place(s); clones belong in an executor work item:\n  %s",
			len(found), strings.Join(found, "\n  "))
	}
}

// gitCalls returns the line of every exec.Command or exec.CommandContext under body whose program
// is the literal "git".
func gitCalls(fset *token.FileSet, body ast.Node) []int {
	var lines []int
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "exec" {
			return true
		}
		program := 0
		if sel.Sel.Name == "CommandContext" {
			program = 1
		}
		if len(call.Args) <= program {
			return true
		}
		lit, ok := call.Args[program].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if name, err := strconv.Unquote(lit.Value); err == nil && name == "git" {
			lines = append(lines, fset.Position(call.Pos()).Line)
		}
		return true
	})
	return lines
}
