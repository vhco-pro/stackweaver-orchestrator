// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package audit_test

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// writeSQL matches a constant statement that writes to audit_logs (not audit_logs_legacy).
var writeSQL = regexp.MustCompile(`(?is)\b(INSERT\s+INTO|UPDATE|DELETE\s+FROM|MERGE\s+INTO|TRUNCATE(\s+TABLE)?)\b[^;]*?\baudit_logs\b`)

var onConflictSQL = regexp.MustCompile(`(?is)\baudit_logs\b[^;]*\bON\s+CONFLICT\b`)

var gormWriteMethods = map[string]bool{
	"Create": true, "CreateInBatches": true, "Save": true, "Updates": true, "Update": true,
	"UpdateColumn": true, "UpdateColumns": true, "Delete": true, "Exec": true, "FirstOrCreate": true,
}

var sqlMethods = map[string]bool{
	"Exec": true, "ExecContext": true, "Query": true, "QueryContext": true, "QueryRow": true,
	"QueryRowContext": true, "Prepare": true, "PrepareContext": true,
}

const (
	corePath       = "github.com/michielvha/stackweaver/core"
	modelsPath     = corePath + "/models"
	repoPath       = corePath + "/repository"
	coreAuditPath  = corePath + "/audit"
	audittestPath  = coreAuditPath + "/audittest"
	recorderPkg    = "github.com/michielvha/stackweaver/backend/internal/services/audit"
	demoseedPrefix = "github.com/michielvha/stackweaver/backend/cmd/demoseed"
)

// guardPolicy says where each restricted write may appear.
type guardPolicy struct {
	// writeAllowed reports whether code may write audit_logs directly: Insert in core/repository, the
	// integrity step in core/models and audittest.
	writeAllowed    func(pkg, file, fn string) bool
	insertAllowed   func(pkg string) bool
	conflictAllowed func(pkg string) bool
	atAllowed       func(pkg string) bool
}

var productionPolicy = guardPolicy{
	writeAllowed: func(pkg, file, fn string) bool {
		base := filepath.Base(file)
		return (pkg == repoPath && base == "audit_log.go" && fn == "Insert") ||
			(pkg == modelsPath && strings.HasPrefix(base, "audit_") && !strings.HasSuffix(base, "_test.go")) ||
			strings.HasPrefix(pkg, audittestPath)
	},
	insertAllowed:   func(pkg string) bool { return pkg == recorderPkg || strings.HasPrefix(pkg, audittestPath) },
	conflictAllowed: func(pkg string) bool { return strings.HasPrefix(pkg, audittestPath) },
	atAllowed: func(pkg string) bool {
		return strings.HasPrefix(pkg, demoseedPrefix) || strings.HasPrefix(pkg, audittestPath)
	},
}

type violation struct {
	pos  token.Position
	fn   string
	rule string
}

func (v violation) String() string { return fmt.Sprintf("%s (%s): %s", v.pos, v.fn, v.rule) }

// TestAuditWritersAreConfined proves AC-06 over the whole monorepo.
func TestAuditWritersAreConfined(t *testing.T) {
	root := workspaceRoot(t)
	pkgs := loadPackages(t, root, "github.com/michielvha/stackweaver/core/...", "github.com/michielvha/stackweaver/backend/...")
	if v := checkWriters(pkgs, productionPolicy); len(v) > 0 {
		lines := make([]string, len(v))
		for i, x := range v {
			lines[i] = x.String()
		}
		t.Fatalf("audit writes outside their allowed places:\n%s", strings.Join(lines, "\n"))
	}
}

// TestAuditWriterGuardExamples holds the guard to AC-06's must-fail and must-pass examples: every
// function named Bad* reports a violation and no function named Good* does.
func TestAuditWriterGuardExamples(t *testing.T) {
	root := workspaceRoot(t)
	dir := filepath.Join(root, "backend/internal/services/audit/testdata/guard")
	pkgs := loadPackages(t, root, "./backend/internal/services/audit/testdata/guard/handler", "./backend/internal/services/audit/testdata/guard/audittestprobe")
	policy := productionPolicy
	probe := filepath.Join(dir, "audittestprobe")
	policy.conflictAllowed = func(pkg string) bool { return strings.HasSuffix(pkg, "/audittestprobe") }
	policy.writeAllowed = func(pkg, file, _ string) bool { return strings.HasPrefix(file, probe) }
	got := map[string]bool{}
	for _, v := range checkWriters(pkgs, policy) {
		got[v.fn] = true
	}
	var declared []string
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok {
					declared = append(declared, fd.Name.Name)
				}
			}
		}
	}
	sort.Strings(declared)
	bad, good := 0, 0
	for _, name := range declared {
		if strings.HasPrefix(name, "Bad") {
			bad++
		} else if strings.HasPrefix(name, "Good") {
			good++
		}
	}
	if bad < 14 || good < 7 {
		t.Fatalf("found %d must-fail and %d must-pass examples, want at least 14 and 7", bad, good)
	}
	for _, name := range declared {
		switch {
		case strings.HasPrefix(name, "Bad") && !got[name]:
			t.Errorf("must-fail example %s passed the guard", name)
		case strings.HasPrefix(name, "Good") && got[name]:
			t.Errorf("must-pass example %s failed the guard", name)
		}
	}
}

func workspaceRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skip("go.work not found: the writer guard runs in the monorepo, which is its gate")
		}
		dir = parent
	}
}

func loadPackages(t *testing.T, root string, patterns ...string) []*packages.Package {
	t.Helper()
	// The patterns select both local modules. Imported dependencies only need export data
	// for type checking, since checkWriters walks the selected packages.
	cfg := &packages.Config{
		Mode:       packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports,
		Dir:        root,
		Tests:      true,
		BuildFlags: []string{"-tags=integration"},
	}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		t.Fatalf("loading packages: %v", err)
	}
	var failed []string
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		for _, e := range p.Errors {
			failed = append(failed, fmt.Sprintf("%s: %v", p.PkgPath, e))
		}
	})
	if len(failed) > 0 {
		t.Fatalf("a package failed to load, so the guard cannot vouch for it:\n%s", strings.Join(failed, "\n"))
	}
	return pkgs
}

// checkWriters returns every restricted write in pkgs that policy does not allow.
func checkWriters(pkgs []*packages.Package, policy guardPolicy) []violation {
	var out []violation
	seen := map[string]bool{}
	for _, p := range pkgs {
		for _, f := range p.Syntax {
			file := p.Fset.Position(f.Pos()).Filename
			if seen[file] {
				continue // a package and its test variant share files
			}
			seen[file] = true
			isTest := strings.HasSuffix(file, "_test.go")
			pkgPath := strings.TrimSuffix(strings.TrimSuffix(p.PkgPath, "_test"), ".test")
			c := &checker{p: p, pkg: pkgPath, file: file, policy: policy, test: isTest}
			c.walk(f)
			out = append(out, c.found...)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pos.String() < out[j].pos.String() })
	return out
}

type checker struct {
	p      *packages.Package
	pkg    string
	file   string
	policy guardPolicy
	test   bool
	fn     string
	found  []violation
}

func (c *checker) report(n ast.Node, rule string) {
	c.found = append(c.found, violation{pos: c.p.Fset.Position(n.Pos()), fn: c.fn, rule: rule})
}

func (c *checker) walk(f *ast.File) {
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok {
			c.fn = ""
			ast.Inspect(d, c.visit)
			continue
		}
		c.fn = fd.Name.Name
		if fd.Body != nil {
			c.checkRecorderCalls(fd.Body)
		}
		ast.Inspect(fd, c.visit)
	}
}

func (c *checker) visit(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.CallExpr:
		c.checkCall(x)
	case *ast.CompositeLit:
		if c.isNamed(c.p.TypesInfo.TypeOf(x), coreAuditPath, "Event") {
			for _, e := range x.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "At" && !c.policy.atAllowed(c.pkg) {
						c.report(x, "Event.At is set outside the dev seeder and audittest")
					}
				}
			}
		}
	case *ast.AssignStmt:
		for _, l := range x.Lhs {
			if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "At" && c.isNamed(c.p.TypesInfo.TypeOf(sel.X), coreAuditPath, "Event") && !c.policy.atAllowed(c.pkg) {
				c.report(x, "Event.At is set outside the dev seeder and audittest")
			}
		}
	}
	return true
}

func (c *checker) checkCall(call *ast.CallExpr) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	method := sel.Sel.Name
	recv := c.p.TypesInfo.TypeOf(sel.X)
	switch {
	case c.isNamed(recv, "gorm.io/gorm", "DB"):
		if method == "Exec" || method == "Raw" {
			c.checkSQLArg(call, 0)
		}
		if gormWriteMethods[method] && method != "Exec" && c.chainTargetsAudit(call, sel) {
			if !c.policy.writeAllowed(c.pkg, c.file, c.fn) {
				c.report(call, "a GORM "+method+" writes audit_logs outside its allowed places")
			}
			if c.chainHasOnConflict(sel.X) && !c.policy.conflictAllowed(c.pkg) {
				c.report(call, "a conflict clause on audit_logs outside audittest")
			}
		}
	case c.isNamed(recv, "database/sql", "DB"), c.isNamed(recv, "database/sql", "Conn"), c.isNamed(recv, "database/sql", "Tx"):
		if sqlMethods[method] {
			c.checkSQLArg(call, sqlArgIndex(method))
		}
	case c.isNamedIn(recv, "github.com/jackc/pgx/v5", "Conn", "Tx"), c.isNamed(recv, "github.com/jackc/pgx/v5/pgxpool", "Pool"):
		if method == "Exec" || method == "Query" || method == "QueryRow" {
			c.checkSQLArg(call, 1)
		}
	case c.isNamed(recv, repoPath, "AuditLogRepository"):
		if method == "Insert" && !c.policy.insertAllowed(c.pkg) {
			c.report(call, "AuditLogRepository.Insert is called outside the recorder and audittest")
		}
	}
}

func sqlArgIndex(method string) int {
	if strings.HasSuffix(method, "Context") {
		return 1
	}
	return 0
}

// checkSQLArg reports a constant SQL argument that writes audit_logs, or puts a conflict clause on it.
func (c *checker) checkSQLArg(call *ast.CallExpr, i int) {
	if i >= len(call.Args) {
		return
	}
	tv, ok := c.p.TypesInfo.Types[call.Args[i]]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return // SQL built at run time is outside the source check
	}
	sql := constant.StringVal(tv.Value)
	if writeSQL.MatchString(sql) && !c.policy.writeAllowed(c.pkg, c.file, c.fn) {
		c.report(call, "a raw statement writes audit_logs outside its allowed places")
	}
	if onConflictSQL.MatchString(sql) && !c.policy.conflictAllowed(c.pkg) {
		c.report(call, "a conflict clause on audit_logs outside audittest")
	}
}

// chainTargetsAudit reports whether a GORM write targets audit_logs: an AuditLog argument, or a
// Model(AuditLog) or Table("audit_logs") earlier in its chain.
func (c *checker) chainTargetsAudit(call *ast.CallExpr, sel *ast.SelectorExpr) bool {
	for _, a := range call.Args {
		if c.isAuditModel(c.p.TypesInfo.TypeOf(a)) {
			return true
		}
	}
	for x := sel.X; ; {
		inner, ok := x.(*ast.CallExpr)
		if !ok {
			return false
		}
		s, ok := inner.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		switch s.Sel.Name {
		case "Model":
			if len(inner.Args) == 1 && c.isAuditModel(c.p.TypesInfo.TypeOf(inner.Args[0])) {
				return true
			}
		case "Table":
			if len(inner.Args) > 0 {
				if tv := c.p.TypesInfo.Types[inner.Args[0]]; tv.Value != nil && strings.Contains(constant.StringVal(tv.Value), "audit_logs") &&
					!strings.Contains(constant.StringVal(tv.Value), "audit_logs_legacy") {
					return true
				}
			}
		}
		x = s.X
	}
}

func (c *checker) chainHasOnConflict(x ast.Expr) bool {
	found := false
	ast.Inspect(x, func(n ast.Node) bool {
		if cl, ok := n.(*ast.CompositeLit); ok && c.isNamed(c.p.TypesInfo.TypeOf(cl), "gorm.io/gorm/clause", "OnConflict") {
			found = true
		}
		return !found
	})
	return found
}

func (c *checker) isAuditModel(t types.Type) bool {
	for t != nil {
		switch u := t.(type) {
		case *types.Pointer:
			t = u.Elem()
		case *types.Slice:
			t = u.Elem()
		default:
			return c.isNamed(t, modelsPath, "AuditLog")
		}
	}
	return false
}

func (c *checker) isNamed(t types.Type, pkg, name string) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == pkg && n.Obj().Name() == name
}

func (c *checker) isNamedIn(t types.Type, pkg string, names ...string) bool {
	for _, n := range names {
		if c.isNamed(t, pkg, n) {
			return true
		}
	}
	return false
}

// isRecorderCall reports whether e calls Record or RecordAll on a core/audit Recorder.
func (c *checker) isRecorderCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Record" && sel.Sel.Name != "RecordAll") {
		return false
	}
	s, ok := c.p.TypesInfo.Selections[sel]
	if !ok {
		return false
	}
	recv := s.Recv()
	if c.isNamed(recv, coreAuditPath, "Recorder") || c.isNamed(recv, recorderPkg, "Recorder") {
		return true
	}
	if iface := recorderInterface(c.p); iface != nil {
		return types.Implements(recv, iface) || types.Implements(types.NewPointer(recv), iface)
	}
	return false
}

func recorderInterface(p *packages.Package) *types.Interface {
	var found *types.Interface
	packages.Visit([]*packages.Package{p}, nil, func(q *packages.Package) {
		if found != nil || q.PkgPath != coreAuditPath || q.Types == nil {
			return
		}
		if obj := q.Types.Scope().Lookup("Recorder"); obj != nil {
			found, _ = obj.Type().Underlying().(*types.Interface)
		}
	})
	return found
}

// checkRecorderCalls walks one function body and requires every recorder call's error to be returned,
// returned wrapped with %w, or passed to ReportWriteFailure in the branch of the if that receives it.
// Test files assert recorder errors explicitly and are outside this rule.
func (c *checker) checkRecorderCalls(body *ast.BlockStmt) {
	if c.test {
		return
	}
	handled := map[ast.Expr]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.BlockStmt:
			for i, st := range s.List {
				if as, ok := st.(*ast.AssignStmt); ok && len(as.Rhs) == 1 && c.isRecorderCall(as.Rhs[0]) {
					handled[as.Rhs[0]] = true
					name := assignedName(as)
					next := (*ast.IfStmt)(nil)
					if i+1 < len(s.List) {
						next, _ = s.List[i+1].(*ast.IfStmt)
					}
					if name == "" || next == nil || next.Init != nil || !checksNotNil(next.Cond, name) || !branchHandles(next.Body, name) {
						c.report(as, "a recorder error is not returned or reported")
					}
				}
			}
		case *ast.IfStmt:
			if as, ok := s.Init.(*ast.AssignStmt); ok && len(as.Rhs) == 1 && c.isRecorderCall(as.Rhs[0]) {
				handled[as.Rhs[0]] = true
				name := assignedName(as)
				if name == "" || !checksNotNil(s.Cond, name) || !branchHandles(s.Body, name) {
					c.report(as, "a recorder error is not returned or reported")
				}
			}
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				if c.isRecorderCall(r) {
					handled[r] = true
				}
				if call, ok := r.(*ast.CallExpr); ok && isErrorfWrap(call) {
					for _, a := range call.Args[1:] {
						if c.isRecorderCall(a) {
							handled[a] = true
						}
					}
				}
			}
		}
		return true
	})
	ast.Inspect(body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && c.isRecorderCall(e) && !handled[e] {
			c.report(e, "a recorder error is not returned or reported")
		}
		return true
	})
}

func assignedName(as *ast.AssignStmt) string {
	if len(as.Lhs) != 1 {
		return ""
	}
	if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
		return id.Name
	}
	return ""
}

func checksNotNil(cond ast.Expr, name string) bool {
	b, ok := cond.(*ast.BinaryExpr)
	if !ok || b.Op != token.NEQ {
		return false
	}
	x, ok1 := b.X.(*ast.Ident)
	y, ok2 := b.Y.(*ast.Ident)
	return ok1 && ok2 && x.Name == name && y.Name == "nil"
}

// branchHandles reports whether the branch returns name, returns it wrapped with %w, or passes it to
// ReportWriteFailure.
func branchHandles(body *ast.BlockStmt, name string) bool {
	for _, st := range body.List {
		switch s := st.(type) {
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				if id, ok := r.(*ast.Ident); ok && id.Name == name {
					return true
				}
				if call, ok := r.(*ast.CallExpr); ok && isErrorfWrap(call) && mentions(call.Args[1:], name) {
					return true
				}
			}
		case *ast.ExprStmt:
			if call, ok := s.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "ReportWriteFailure" && mentions(call.Args, name) {
					return true
				}
			}
		}
	}
	return false
}

func isErrorfWrap(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Errorf" || len(call.Args) < 2 {
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	return ok && strings.Contains(lit.Value, "%w")
}

func mentions(args []ast.Expr, name string) bool {
	for _, a := range args {
		if id, ok := a.(*ast.Ident); ok && id.Name == name {
			return true
		}
	}
	return false
}
