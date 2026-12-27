// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

// The RBAC lookup memo (docs/internal/plans/security/rbac-lookup-reuse.md, D3) serves GET and HEAD
// requests only, on the premise that a read-only handler never writes a row the memo holds: a
// handler that wrote one and then checked a permission would be answered from the row it had just
// replaced. This test holds that premise with a call graph rather than a list of handler names, so
// a new writer, or a new path from a read-only handler to an old one, is caught without editing it.

import (
	"go/constant"
	"go/types"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/gin-gonic/gin"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/dbtest"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	modelsPath     = "github.com/michielvha/stackweaver/core/models"
	gormPath       = "gorm.io/gorm"
	middlewarePath = "github.com/michielvha/stackweaver/backend/internal/api/middleware"
	authPath       = "github.com/michielvha/stackweaver/backend/internal/services/auth"
	rbacPath       = "github.com/michielvha/stackweaver/backend/internal/services/rbac"
	modulePrefix   = "github.com/michielvha/stackweaver/"
)

// memoizedModels are the models whose tables the lookup memo reads: the project with its
// organization and workspaces, membership, teams and their organization, project and workspace
// access.
var memoizedModels = map[string]bool{
	"Project": true, "Organization": true, "Workspace": true, "OrganizationMember": true,
	"Team": true, "TeamMember": true, "TeamOrganizationAccess": true, "TeamProjectAccess": true,
	"TeamWorkspaceAccess": true,
}

var memoizedTableWrite = regexp.MustCompile(`(?i)\b(insert\s+into|update|delete\s+from)\s+"?(projects|organizations|workspaces|organization_members|teams|team_members|team_organization_accesses|team_project_accesses|team_workspace_accesses)\b`)

// resourceCountWriter is the one writer of a memoized table that a read-only route may reach. The
// first read of a stored state processes it and stores the workspace's resource count
// (docs/internal/plans/features/terraform/opentofu-run-path-corrections.md, D2). The memo's premise
// still holds, because no permission answer depends on that column. checkResourceCountWriter proves
// both halves: the statement sets resource_count alone, and no permission check reads it.
const resourceCountWriter = "(*github.com/michielvha/stackweaver/core/repository.StateVersionResourceRepository).SyncWorkspaceResourceCount"

var gormWrites = map[string]bool{
	"Create": true, "CreateInBatches": true, "Save": true, "Update": true, "Updates": true,
	"UpdateColumn": true, "UpdateColumns": true, "Delete": true, "Exec": true, "FirstOrCreate": true,
}

var associationWrites = map[string]bool{
	"Append": true, "Replace": true, "Delete": true, "Clear": true,
}

func TestReadOnlyRoutesWriteNoMemoizedTable(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	db, err := dbtest.Open(t, dbURL, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	v2routes.SetupV2Routes(r, db, nil, nil)

	g := loadCallGraph(t)
	names := indexFunctions(g.prog)
	g.checkResourceCountWriter(t)

	// Every route of the group runs the middleware, so every middleware function is a root too.
	var middleware []*ssa.Function
	for fn := range ssautil.AllFunctions(g.prog) {
		if fn.Pkg == nil {
			continue
		}
		switch fn.Pkg.Pkg.Path() {
		case middlewarePath:
			middleware = append(middleware, fn)
		case authPath:
			if strings.HasPrefix(fn.Name(), "AuthenticateMiddleware") || strings.HasPrefix(fn.Name(), "authenticate") {
				middleware = append(middleware, fn)
			}
		}
	}
	for _, fn := range middleware {
		if path := g.pathToWriter(fn); path != nil {
			t.Errorf("middleware %s reaches a writer of a memoized table: %s", fn, strings.Join(path, " -> "))
		}
	}

	// Every handler of every read-only route's chain, middleware included, is a root.
	var walked, handlers int
	for _, rt := range routeChains(t, r) {
		if rt.method != "GET" && rt.method != "HEAD" || !strings.HasPrefix(rt.path, "/api/v2/") {
			continue
		}
		walked++
		for _, h := range rt.chain {
			handlers++
			fn := names.lookup(h)
			if fn == nil {
				t.Errorf("%s %s: handler %s has no SSA function, so it cannot be judged", rt.method, rt.path, h)
				continue
			}
			if path := g.pathToWriter(fn); path != nil {
				t.Errorf("%s %s reaches a writer of a memoized table through %s: %s", rt.method, rt.path, h, strings.Join(path, " -> "))
			}
		}
	}
	if walked < 100 {
		t.Fatalf("only %d read-only /api/v2 routes walked - SetupV2Routes did not build the full surface", walked)
	}

	// The guard must reject a read-only handler that writes: a scratch handler that adds a team
	// member, compiled into this test package, stands in for one.
	scratch := names.lookup("github.com/michielvha/stackweaver/backend/internal/api/v2/routes_test.scratchWritingHandler.func1")
	if scratch == nil {
		t.Fatal("the scratch writing handler was not loaded")
	}
	if g.pathToWriter(scratch) == nil {
		t.Error("the guard does not see the scratch handler's team member write")
	}
	t.Logf("walked %d read-only routes (%d chain handlers) and %d middleware functions against %d writers", walked, handlers, len(middleware), len(g.writers))
}

// checkResourceCountWriter fails unless the exempted writer runs exactly one statement on a memoized
// table, that statement sets resource_count alone, and no function of the permission packages reads
// the column.
func (g *graph) checkResourceCountWriter(t *testing.T) {
	t.Helper()
	if g.resourceCount == nil {
		t.Fatalf("%s is not a writer of a memoized table; remove its exemption", resourceCountWriter)
	}
	var statements []string
	for _, text := range stringConstants(g.resourceCount) {
		if memoizedTableWrite.MatchString(text) {
			statements = append(statements, text)
		}
	}
	if len(statements) != 1 || writesMemoizedModel(g.resourceCount) {
		t.Fatalf("%s must write a memoized table with one SQL statement, found %q", resourceCountWriter, statements)
	}
	if columns := assignedColumns(statements[0]); !slices.Equal(columns, []string{"resource_count"}) {
		t.Errorf("%s sets %q, want resource_count alone", resourceCountWriter, columns)
	}
	checked := 0
	for fn := range ssautil.AllFunctions(g.prog) {
		if fn.Pkg == nil || strings.HasSuffix(g.prog.Fset.Position(fn.Pos()).Filename, "_test.go") {
			continue
		}
		switch fn.Pkg.Pkg.Path() {
		case rbacPath, authPath, middlewarePath:
			checked++
			if readsResourceCount(fn) {
				t.Errorf("%s reads resource_count, so a read-only route may not write it", fn)
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d functions of the permission packages checked", checked)
	}
	scratch := indexFunctions(g.prog).lookup("github.com/michielvha/stackweaver/backend/internal/api/v2/routes_test.scratchCountReader")
	if scratch == nil || !readsResourceCount(scratch) {
		t.Error("the guard does not see the scratch function's read of the resource count")
	}
}

// TestAssignedColumns holds the parser the resource count exemption rests on.
func TestAssignedColumns(t *testing.T) {
	for sql, want := range map[string][]string{
		"UPDATE workspaces SET resource_count = 1 WHERE id = ?":                                                      {"resource_count"},
		"UPDATE workspaces w\nSET resource_count = (SELECT count(*), max(a) FROM x WHERE y = 1)\nFROM z WHERE q = 2": {"resource_count"},
		"UPDATE workspaces SET resource_count = f(1, 2), project_id = ? WHERE id = ?":                                {"resource_count", "project_id"},
		"UPDATE workspaces SET (resource_count, project_id) = (1, 2)":                                                {"(resource_count, project_id)"},
		"UPDATE workspaces SET resource_count = 1; UPDATE teams SET name = 'x'":                                      nil,
		"DELETE FROM workspaces WHERE id = ?":                                                                        nil,
	} {
		if got := assignedColumns(sql); !slices.Equal(got, want) {
			t.Errorf("assignedColumns(%q) = %q, want %q", sql, got, want)
		}
	}
}

// assignedColumns returns what the SET clause of a single UPDATE statement assigns, or nil when sql
// is anything else.
func assignedColumns(sql string) []string {
	sql = strings.ToLower(strings.Join(strings.Fields(sql), " "))
	head, rest, ok := strings.Cut(sql, " set ")
	if !ok || !strings.HasPrefix(head, "update ") || strings.Contains(sql, ";") {
		return nil
	}
	var columns []string
	depth, start := 0, 0
	add := func(end int) {
		column, _, _ := strings.Cut(rest[start:end], " = ")
		columns = append(columns, strings.TrimSpace(column))
		start = end + 1
	}
	for i := range len(rest) {
		switch {
		case rest[i] == '(':
			depth++
		case rest[i] == ')':
			depth--
		case depth == 0 && rest[i] == ',':
			add(i)
		case depth == 0 && (strings.HasPrefix(rest[i:], " from ") || strings.HasPrefix(rest[i:], " where ")):
			add(i)
			return columns
		}
	}
	add(len(rest))
	return columns
}

// readsResourceCount reports whether fn touches models.Workspace's ResourceCount field or names its
// column in a string.
func readsResourceCount(fn *ssa.Function) bool {
	for _, text := range stringConstants(fn) {
		if strings.Contains(strings.ToLower(text), "resource_count") {
			return true
		}
	}
	isCount := func(t types.Type, field int) bool {
		if p, ok := t.Underlying().(*types.Pointer); ok {
			t = p.Elem()
		}
		named, ok := t.(*types.Named)
		if !ok || named.Obj().Name() != "Workspace" || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != modelsPath {
			return false
		}
		return named.Underlying().(*types.Struct).Field(field).Name() == "ResourceCount"
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch v := instr.(type) {
			case *ssa.FieldAddr:
				if isCount(v.X.Type(), v.Field) {
					return true
				}
			case *ssa.Field:
				if isCount(v.X.Type(), v.Field) {
					return true
				}
			}
		}
	}
	return false
}

// stringConstants returns every string constant fn uses.
func stringConstants(fn *ssa.Function) []string {
	var out []string
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			for _, op := range instr.Operands(nil) {
				if op == nil || *op == nil {
					continue
				}
				if c, ok := (*op).(*ssa.Const); ok && c.Value != nil && c.Value.Kind() == constant.String {
					out = append(out, constant.StringVal(c.Value))
				}
			}
		}
	}
	return out
}

type routeChain struct {
	method, path string
	chain        []string
}

// routeChains lists every route the engine serves with the runtime name of each handler in its
// chain, the middleware the route's groups added included. gin reports only a route's last
// handler, so this reads its route trees, which gin does not export.
func routeChains(t *testing.T, engine *gin.Engine) []routeChain {
	t.Helper()
	unexported := func(v reflect.Value) reflect.Value {
		return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem() //nolint:gosec // Reads gin's unexported route trees in a test; nothing is written.
	}
	trees := unexported(reflect.ValueOf(engine).Elem().FieldByName("trees"))
	if !trees.IsValid() || trees.Len() == 0 {
		t.Fatal("gin's route trees are not where this test reads them")
	}
	var out []routeChain
	var walk func(method string, n reflect.Value)
	walk = func(method string, n reflect.Value) {
		if n.IsNil() {
			return
		}
		node := n.Elem()
		handlers := unexported(node.FieldByName("handlers"))
		if handlers.Len() > 0 {
			rc := routeChain{method: method, path: unexported(node.FieldByName("fullPath")).String()}
			for i := range handlers.Len() {
				rc.chain = append(rc.chain, runtime.FuncForPC(handlers.Index(i).Pointer()).Name())
			}
			out = append(out, rc)
		}
		children := unexported(node.FieldByName("children"))
		for i := range children.Len() {
			walk(method, children.Index(i))
		}
	}
	for i := range trees.Len() {
		tree := trees.Index(i)
		walk(unexported(tree.FieldByName("method")).String(), unexported(tree.FieldByName("root")))
	}
	if len(out) != len(engine.Routes()) {
		t.Fatalf("read %d routes from gin's trees, gin reports %d", len(out), len(engine.Routes()))
	}
	return out
}

type graph struct {
	prog    *ssa.Program
	cg      *callgraph.Graph
	writers map[*ssa.Function]bool
	memo    map[*ssa.Function][]string
	// resourceCount is the exempted writer; writers does not hold it.
	resourceCount *ssa.Function
}

func loadCallGraph(t *testing.T) *graph {
	t.Helper()
	cfg := &packages.Config{Mode: packages.LoadAllSyntax, Tests: true, Dir: "."}
	pkgs, err := packages.Load(cfg, "github.com/michielvha/stackweaver/backend/...")
	if err != nil {
		t.Fatalf("loading packages: %v", err)
	}
	if n := packages.PrintErrors(pkgs); n > 0 {
		t.Fatalf("%d package errors", n)
	}
	prog, _ := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	all := ssautil.AllFunctions(prog)
	g := &graph{prog: prog, cg: vta.CallGraph(all, cha.CallGraph(prog)), writers: map[*ssa.Function]bool{}, memo: map[*ssa.Function][]string{}}
	for fn := range all {
		switch {
		case !writesMemoizedTable(fn):
		case fn.String() == resourceCountWriter:
			g.resourceCount = fn
		default:
			g.writers[fn] = true
		}
	}
	if len(g.writers) == 0 {
		t.Fatal("no writer of a memoized table found; the detector is broken")
	}
	return g
}

// writesMemoizedTable reports whether fn runs a GORM write whose target is a memoized model (the
// value it writes, or the Model or Table its receiver chain names), or runs SQL that writes a
// memoized table.
func writesMemoizedTable(fn *ssa.Function) bool {
	return slices.ContainsFunc(stringConstants(fn), memoizedTableWrite.MatchString) || writesMemoizedModel(fn)
}

// writesMemoizedModel reports whether fn runs a GORM write whose target is a memoized model.
func writesMemoizedModel(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			name, kind := gormMethod(call.Common())
			write := kind == "DB" && gormWrites[name] || kind == "Association" && associationWrites[name]
			if write && targetsMemoizedModel(call.Common()) {
				return true
			}
		}
	}
	return false
}

// gormMethod names a static call to a method of gorm.DB or gorm.Association.
func gormMethod(common *ssa.CallCommon) (name, kind string) {
	callee := common.StaticCallee()
	if callee == nil || callee.Signature.Recv() == nil {
		return "", ""
	}
	named, ok := deref(callee.Signature.Recv().Type()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != gormPath {
		return "", ""
	}
	return callee.Name(), named.Obj().Name()
}

// targetsMemoizedModel follows a GORM write's arguments and its receiver chain back through
// Model, Table and the other chained calls.
func targetsMemoizedModel(common *ssa.CallCommon) bool {
	for {
		for _, arg := range common.Args[1:] {
			if mi, ok := arg.(*ssa.MakeInterface); ok {
				arg = mi.X
			}
			if namesMemoizedModel(arg.Type()) {
				return true
			}
			if c, ok := arg.(*ssa.Const); ok && c.Value != nil && c.Value.Kind() == constant.String &&
				memoizedTables[strings.Trim(constant.StringVal(c.Value), `"`)] {
				return true
			}
		}
		recv, ok := common.Args[0].(*ssa.Call)
		if !ok {
			return false
		}
		if name, _ := gormMethod(recv.Common()); name == "" {
			return false
		}
		common = recv.Common()
	}
}

var memoizedTables = map[string]bool{
	"projects": true, "organizations": true, "workspaces": true, "organization_members": true,
	"teams": true, "team_members": true, "team_organization_accesses": true,
	"team_project_accesses": true, "team_workspace_accesses": true,
}

func namesMemoizedModel(t types.Type) bool {
	for {
		switch u := t.(type) {
		case *types.Pointer:
			t = u.Elem()
			continue
		case *types.Slice:
			t = u.Elem()
			continue
		case *types.Named:
			obj := u.Obj()
			return obj.Pkg() != nil && obj.Pkg().Path() == modelsPath && memoizedModels[obj.Name()]
		}
		return false
	}
}

func deref(t types.Type) types.Type {
	if p, ok := t.(*types.Pointer); ok {
		return p.Elem()
	}
	return t
}

// pathToWriter returns the call path from fn to a writer of a memoized table, or nil.
func (g *graph) pathToWriter(fn *ssa.Function) []string {
	type step struct {
		fn   *ssa.Function
		prev *step
	}
	seen := map[*ssa.Function]bool{fn: true}
	queue := []*step{{fn: fn}}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if g.writers[s.fn] {
			var path []string
			for p := s; p != nil; p = p.prev {
				path = append([]string{p.fn.String()}, path...)
			}
			return path
		}
		for _, next := range g.successors(s.fn) {
			if !seen[next] {
				seen[next] = true
				queue = append(queue, &step{fn: next, prev: s})
			}
		}
	}
	return nil
}

// successors are the functions fn may run: its callees in the call graph, and every function it
// hands on as a value (a closure, a method value, a function reference), which a library such as
// GORM's Transaction calls on its behalf. The walk stays inside this module: a library writes a
// table only through a function of ours, and following a library's own dispatch (GORM's callback
// processor runs every registered callback) would connect every read to every write.
func (g *graph) successors(fn *ssa.Function) []*ssa.Function {
	var out []*ssa.Function
	if node := g.cg.Nodes[fn]; node != nil {
		for _, e := range node.Out {
			if ours(e.Callee.Func) {
				out = append(out, e.Callee.Func)
			}
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if mc, ok := instr.(*ssa.MakeClosure); ok {
				if f, ok := mc.Fn.(*ssa.Function); ok && ours(f) {
					out = append(out, f)
				}
			}
			for _, op := range instr.Operands(nil) {
				if op == nil || *op == nil {
					continue
				}
				if f, ok := (*op).(*ssa.Function); ok && ours(f) {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func ours(fn *ssa.Function) bool {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	if fn.Pkg != nil {
		return strings.HasPrefix(fn.Pkg.Pkg.Path(), modulePrefix)
	}
	// A wrapper ($bound, $thunk) has no package; judge it by what it wraps.
	if fn.Object() != nil && fn.Object().Pkg() != nil {
		return strings.HasPrefix(fn.Object().Pkg().Path(), modulePrefix)
	}
	return false
}

type functionIndex map[string]*ssa.Function

func indexFunctions(prog *ssa.Program) functionIndex {
	idx := functionIndex{}
	for fn := range ssautil.AllFunctions(prog) {
		idx[fn.String()] = fn
	}
	return idx
}

var (
	ginClosureSuffix = regexp.MustCompile(`(\.func\d+|\.\d+)+$`)
	closureLevel     = regexp.MustCompile(`\.(?:func)?(\d+)`)
	pointerMethod    = regexp.MustCompile(`^(.*)\.\(\*(\w+)\)\.(\w+)$`)
	valueMethod      = regexp.MustCompile(`^(.*)\.(\w+)\.(\w+)$`)
)

// lookup finds the SSA function for a runtime function name as gin reports it: a method value
// ends in -fm, a closure in .funcN with .K for each nested level.
func (idx functionIndex) lookup(name string) *ssa.Function {
	name = strings.TrimSuffix(name, "-fm")
	suffix := ""
	if loc := ginClosureSuffix.FindStringIndex(name); loc != nil {
		suffix = closureLevel.ReplaceAllString(name[loc[0]:], "$$$1")
		name = name[:loc[0]]
	}
	candidates := []string{name}
	if m := pointerMethod.FindStringSubmatch(name); m != nil {
		candidates = []string{"(*" + m[1] + "." + m[2] + ")." + m[3]}
	} else if m := valueMethod.FindStringSubmatch(name); m != nil {
		candidates = append(candidates, "("+m[1]+"."+m[2]+")."+m[3], "(*"+m[1]+"."+m[2]+")."+m[3])
	}
	for _, c := range candidates {
		if fn := idx[c+suffix]; fn != nil {
			return fn
		}
	}
	return nil
}
