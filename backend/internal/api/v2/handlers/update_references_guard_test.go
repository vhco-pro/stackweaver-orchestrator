// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// decidedReferences are the members of update requests that name something and are bound without a
// null-aware type, each with what a null does there. A new one belongs here only when its null is
// already told apart from a member that was not sent, or when it names no object of the platform.
var decidedReferences = map[string]string{ //nolint:gosec // G101: names of request members, not credentials
	"UpdateOrganizationRequestV2 relationships.default-agent-pool":   "a null clears it: the relationship itself is a pointer",
	"updateGitCredentialRequest relationships.vcs-connection":        "a null clears it: the relationship itself is a pointer",
	"updateGitCredentialRequest relationships.workspaces":            "an update never changes grants; they have routes of their own",
	"updateGitCredentialRequest relationships.projects":              "an update never changes grants; they have routes of their own",
	"UpdateNodeRequest relationships.inventory-source":               "a null is refused: the relationship itself is a pointer",
	"ReplaceWorkflowGraphRequest relationships.nodes":                "a null or missing list is refused by graphRequest, so leaving it out never deletes every step",
	"ReplaceWorkflowGraphRequest relationships.edges":                "a null or missing list is refused by graphRequest, so leaving it out never deletes every link",
	"graphSourceModeProbe relationships.nodes":                       "the probe reads only each step's source-mode, to refuse it, and changes nothing",
	"UpdateAgentPoolRequestV2 relationships.allowed-workspaces":      "a null is refused by jsonAPIRelationship.refs",
	"UpdateAgentPoolRequestV2 relationships.allowed-projects":        "a null is refused by jsonAPIRelationship.refs",
	"UpdateAgentPoolRequestV2 relationships.excluded-workspaces":     "a null is refused by jsonAPIRelationship.refs",
	"UpdateProjectRequestV2 relationships.tag-bindings":              "tags are values, not objects; a null removes them all",
	"updateProjectByIDRequest relationships.tag-bindings":            "tags are values, not objects; a null removes them all",
	"UpdateWorkspaceRequestV2 relationships.tag-bindings":            "tags are values, not objects; a null removes them all",
	"updateWorkspaceByIDRequest relationships.tag-bindings":          "tags are values, not objects; a null removes them all",
	"UpdateVariableSetRequestV2 relationships.vars":                  "an update never changes variables; they have routes of their own",
	"updateWorkspaceTaskRequest relationships.task":                  "an update never changes the task",
	"UpdateAccountWelcomeRequest relationships.organization":         "it says which organization a step is about and changes nothing; a null is refused like a missing one",
	"AssignSSHKeyRequest attributes.id":                              "a null unassigns the key: the member is read as raw JSON",
	"UpdateWorkspaceRequestV2 vcs-repo.oauth-token-id":               "a null member names no connection, while a null vcs-repo disconnects",
	"updateWorkspaceByIDRequest vcs-repo.oauth-token-id":             "a null member names no connection, while a null vcs-repo disconnects",
	"UpdateWorkspaceRequestV2 vcs-repo.github-app-installation-id":   "a null member names no connection, while a null vcs-repo disconnects",
	"updateWorkspaceByIDRequest vcs-repo.github-app-installation-id": "a null member names no connection, while a null vcs-repo disconnects",
	"UpdateInventorySourceRequest attributes.group-by-instance-id":   "a flag, not an object",
	"UpdateCredentialRequest attributes.aws-access-key-id":           "a value of the credential, not an object",
	"UpdateCredentialRequest attributes.azure-tenant-id":             "a value of the credential, not an object",
	"UpdateCredentialRequest attributes.azure-client-id":             "a value of the credential, not an object",
	"UpdateCredentialRequest attributes.azure-subscription-id":       "a value of the credential, not an object",
	"UpdateCredentialRequest attributes.vault-id":                    "the label of a vault, not an object",
	"updateIdentityBindingRequest attributes.azure-subscription-id":  "a value of the binding, not an object",
	"UpdateAzureOIDCConfigRequest attributes.client-id":              "a value of the configuration, not an object",
	"UpdateAzureOIDCConfigRequest attributes.subscription-id":        "a value of the configuration, not an object",
	"UpdateAzureOIDCConfigRequest attributes.tenant-id":              "a value of the configuration, not an object",
}

var namesObject = regexp.MustCompile(`(^|[-_])ids?$`)

// updateHandlers are the names of the methods registered for a PATCH or PUT route.
func updateHandlers(t *testing.T) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	for _, name := range []string{"../routes/routes.go", "../routes/ansible_routes.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			if verb, ok := call.Fun.(*ast.SelectorExpr); ok && (verb.Sel.Name == "PATCH" || verb.Sel.Name == "PUT") {
				if handler, ok := call.Args[len(call.Args)-1].(*ast.SelectorExpr); ok {
					found[handler.Sel.Name] = true
				}
			}
			return true
		})
	}
	return found
}

// An update attribute that names another object is bound so that a null and a member that was not
// sent are told apart (#1660). A plain pointer reads both as nil, and the update answers 200 to a
// null that changed nothing.
//
// It reads the methods registered for PATCH and PUT, and recognises an object by an attribute called
// an id or by a relationship. An attribute that names one in another way, or a decision the handler
// does not carry out, is for TestNullInAnUpdateClearsOrIsRefused.
func TestUpdateReferencesDecideWhatNullDoes(t *testing.T) {
	used, requests, handlers := map[string]bool{}, 0, updateHandlers(t)
	for _, dir := range []string{".", "ansible", "terraform"} {
		fset := token.NewFileSet()
		pkgs, err := parser.ParseDir(fset, dir, func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0) //nolint:staticcheck // the syntax of one directory is all this reads
		if err != nil {
			t.Fatalf("parsing %s: %v", dir, err)
		}
		for _, pkg := range pkgs {
			types := map[string]ast.Expr{}
			var updates []*ast.FuncDecl
			for _, file := range pkg.Files {
				ast.Inspect(file, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.TypeSpec:
						types[n.Name.Name] = n.Type
					case *ast.FuncDecl:
						if n.Recv != nil && handlers[n.Name.Name] {
							updates = append(updates, n)
						}
					}
					return true
				})
			}
			names := map[string]bool{}
			for _, fn := range updates {
				for name := range boundRequests(types, fn) {
					names[name] = true
				}
			}
			for name := range names {
				typ := types[name]
				requests++
				for _, member := range undecidedReferences(types, typ) {
					key := name + " " + member
					if _, ok := decidedReferences[key]; ok {
						used[key] = true
						continue
					}
					t.Errorf("%s: %s names another object and is bound without jsonapi.Nullable, jsonapi.NotNull or jsonapi.RelationshipUpdate, "+
						"so an update cannot tell a null from a member that was not sent. Bind it with one and add it to TestNullInAnUpdateClearsOrIsRefused", dir, key)
				}
			}
		}
	}
	if requests < 35 {
		t.Errorf("read %d update requests, so the handlers are no longer found the way this test looks for them", requests)
	}
	for key := range decidedReferences {
		if !used[key] {
			t.Errorf("decidedReferences names %q, which no update request binds any more", key)
		}
	}
}

// boundRequests are the types of a handler's variables that hold a document: a struct declared in the
// package with a data member.
func boundRequests(types map[string]ast.Expr, fn *ast.FuncDecl) map[string]bool {
	found := map[string]bool{}
	ast.Inspect(fn, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		id, ok := spec.Type.(*ast.Ident)
		if !ok {
			return true
		}
		if st := structOf(types, id); st != nil {
			for _, field := range st.Fields.List {
				found[id.Name] = found[id.Name] || jsonName(field) == "data"
			}
		}
		return true
	})
	maps.DeleteFunc(found, func(_ string, document bool) bool { return !document })
	return found
}

// undecidedReferences lists the members under data that name an object and whose type reads a null
// like a missing member: an attribute called an id, or any relationship.
func undecidedReferences(types map[string]ast.Expr, request ast.Expr) []string {
	var found []string
	var walk func(typ ast.Expr, path []string)
	walk = func(typ ast.Expr, path []string) {
		st := structOf(types, typ)
		if st == nil {
			return
		}
		for _, field := range st.Fields.List {
			name := jsonName(field)
			if name == "" && len(field.Names) == 0 { // embedded
				walk(field.Type, path)
				continue
			}
			at := append(append([]string{}, path...), name)
			member := strings.TrimPrefix(strings.TrimPrefix(strings.Join(at, "."), "data."), "attributes.vcs-repo.")
			if strings.HasPrefix(strings.Join(at, "."), "data.attributes.vcs-repo.") {
				member = "vcs-repo." + member
			}
			switch {
			case len(path) == 2 && path[1] == "relationships":
				if !nullAware(types, field.Type) {
					found = append(found, member)
				}
			case len(path) >= 2 && namesObject.MatchString(name):
				if !nullAware(types, field.Type) {
					found = append(found, member)
				}
			default:
				walk(field.Type, at)
			}
		}
	}
	walk(request, nil)
	return found
}

// nullAware reports a type that keeps a null apart: one of jsonapi's, or a relationship whose data
// is one of them.
func nullAware(types map[string]ast.Expr, typ ast.Expr) bool {
	if ix, ok := typ.(*ast.IndexExpr); ok {
		typ = ix.X
	}
	if sel, ok := typ.(*ast.SelectorExpr); ok {
		pkg, _ := sel.X.(*ast.Ident)
		switch sel.Sel.Name {
		case "Nullable", "NotNull", "RelationshipUpdate", "FixedRelationshipUpdate":
			return pkg != nil && pkg.Name == "jsonapi"
		}
		return false
	}
	if _, pointer := typ.(*ast.StarExpr); pointer {
		return false
	}
	if st := structOf(types, typ); st != nil {
		for _, field := range st.Fields.List {
			if jsonName(field) == "data" {
				return nullAware(types, field.Type)
			}
		}
	}
	return false
}

func structOf(types map[string]ast.Expr, typ ast.Expr) *ast.StructType {
	switch typ := typ.(type) {
	case *ast.IndexExpr:
		if nullAware(types, typ) {
			return structOf(types, typ.Index)
		}
	case *ast.StarExpr:
		return structOf(types, typ.X)
	case *ast.Ident:
		if named, ok := types[typ.Name]; ok {
			return structOf(types, named)
		}
	case *ast.StructType:
		return typ
	}
	return nil
}

func jsonName(field *ast.Field) string {
	if field.Tag == nil {
		return ""
	}
	tag, err := strconv.Unquote(field.Tag.Value)
	if err != nil {
		return ""
	}
	name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
	return name
}
