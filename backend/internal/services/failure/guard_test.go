// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package failure

import (
	"fmt"
	"go/ast"
	"go/types"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// guarded are the packages that talk to the identity provider or check who is calling, with the
// prefix of the files that do.
var guarded = map[string]string{
	"internal/api/v2/handlers": "auth_",
	"internal/services/auth":   "",
	"internal/api/middleware":  "",
}

// TestGuard_AuthCodeLogsNoErrorText fails when a log call in the guarded files takes an error or an
// error's text, which can repeat what the other side wrote, instead of its Class. It also holds
// this package's own words to constants, since Class repeats them.
func TestGuard_AuthCodeLogsNoErrorText(t *testing.T) {
	patterns := []string{"./internal/services/failure/testdata/guard"}
	for dir := range guarded {
		patterns = append(patterns, "./"+dir)
	}
	loaded, err := packages.Load(&packages.Config{Mode: packages.LoadSyntax, Dir: "../../.."}, patterns...)
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(loaded) != 0 {
		t.Fatal("the guarded packages do not load")
	}
	var sample []string
	logCalls := 0
	for _, pkg := range loaded {
		if strings.HasSuffix(pkg.PkgPath, "/testdata/guard") {
			sample, _ = violations(pkg, "")
			continue
		}
		_, dir, _ := strings.Cut(pkg.PkgPath, "/backend/")
		prefix, ok := guarded[dir]
		if !ok {
			t.Fatalf("unexpected package %s", pkg.PkgPath)
		}
		found, calls := violations(pkg, prefix)
		logCalls += calls
		for _, v := range found {
			t.Error(v)
		}
	}
	if logCalls < 50 {
		t.Errorf("the guard saw %d log calls; it no longer recognizes them", logCalls)
	}
	// The sample breaks each rule once, so the guard is known to see them.
	want := []string{"14: a log call takes an error", "15: a log call takes an error", "16: a log call takes an error's text", "17: a log call takes an error", "18: a failure text is not a constant", "19: formats an error into text", "20: returns an error's text"}
	if !slices.Equal(sample, want) {
		t.Errorf("the guard found in its sample:\n%s\nwant:\n%s", strings.Join(sample, "\n"), strings.Join(want, "\n"))
	}
}

func violations(pkg *packages.Package, prefix string) (found []string, logCalls int) {
	errorType := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	isError := func(e ast.Expr) bool {
		typ := pkg.TypesInfo.TypeOf(e)
		return typ != nil && types.Implements(typ, errorType)
	}
	errorText := func(e ast.Expr) bool {
		call, ok := ast.Unparen(e).(*ast.CallExpr)
		if !ok || len(call.Args) != 0 {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Error" && isError(sel.X)
	}
	for _, file := range pkg.Syntax {
		name := filepath.Base(pkg.Fset.Position(file.Pos()).Filename)
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		report := func(n ast.Node, what string) {
			at := pkg.Fset.Position(n.Pos())
			where := fmt.Sprintf("%s:%d", name, at.Line)
			if prefix == "" && name == "sample.go" {
				where = fmt.Sprint(at.Line)
			}
			found = append(found, where+": "+what)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ReturnStmt:
				for _, result := range n.Results {
					ast.Inspect(result, func(part ast.Node) bool {
						switch part.(type) {
						case *ast.CompositeLit: // an answer to the caller, not a reason for a log
							return false
						case *ast.FuncLit: // its own returns are looked at on their own
							return false
						}
						if e, ok := part.(ast.Expr); ok && errorText(e) {
							report(e, "returns an error's text")
						}
						return true
					})
				}
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				from := ""
				if fn := pkg.TypesInfo.Uses[sel.Sel]; fn != nil && fn.Pkg() != nil {
					from = fn.Pkg().Path()
				}
				switch {
				case from == "fmt" && strings.HasPrefix(sel.Sel.Name, "Sprint"):
					if slices.ContainsFunc(n.Args, isError) {
						report(n, "formats an error into text")
					}
				case strings.HasSuffix(from, "/internal/services/failure") && slices.Contains([]string{"New", "Status", "Wrap"}, sel.Sel.Name):
					if pkg.TypesInfo.Types[n.Args[0]].Value == nil {
						report(n, "a failure text is not a constant")
					}
				case from == "log" || from == "log/slog" || strings.HasSuffix(from, "/logger") || sel.Sel.Name == "warnf":
					logCalls++
					for _, arg := range n.Args {
						if isError(arg) {
							report(arg, "a log call takes an error")
							continue
						}
						ast.Inspect(arg, func(part ast.Node) bool {
							if e, ok := part.(ast.Expr); ok && errorText(e) {
								report(e, "a log call takes an error's text")
							}
							return true
						})
					}
				}
			}
			return true
		})
	}
	return found, logCalls
}
