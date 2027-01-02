// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Inventory, host and group variables keep every number's exact value through the six hand writes
// (#1274, AC-02), and a write whose variables hold a number jsonb cannot store answers 422 and
// writes nothing (AC-03).
//
// Every body is written as raw JSON, so the request carries the literal under test, and every
// response is decoded with jsonexact, so the test sees the literal the API wrote. Host and group
// PATCH responses carry the sent literal and the inventory PATCH response the database's spelling
// (D-03), so a PATCH response is checked by exact value; GET responses and SQL are checked by
// spelling.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestExactNumbers

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/jsonexact"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

const (
	exactNotStorableDetail = "data.attributes.variables holds a number outside the range the database can store"
	exactNamePrefix        = "exactnum-"
)

// exactNumbersWorld is the shared authz fixture with the inventory, host and group write routes.
type exactNumbersWorld struct {
	*ansibleAuthzFixture
	router    *gin.Engine
	orgID     uuid.UUID
	orgName   string
	projectID uuid.UUID
}

func setupExactNumbers(t *testing.T) *exactNumbersWorld {
	t.Helper()
	f := setupAnsibleSubResourceAuthz(t)
	db := f.db
	var inv models.AnsibleInventory
	if err := db.First(&inv, "id = ?", f.inventoryID).Error; err != nil {
		t.Fatalf("reading the fixture inventory: %v", err)
	}
	var org models.Organization
	if err := db.First(&org, "id = ?", inv.OrganizationID).Error; err != nil {
		t.Fatalf("reading the fixture organization: %v", err)
	}
	// Registered after the fixture's cleanup, so it runs first: the inventories this test created go
	// before their organization. An inventory create no longer makes a default project; removing
	// one named "default" keeps a run that failed before that change from leaving it behind.
	t.Cleanup(func() {
		db.Where("organization_id = ? AND name LIKE ?", org.ID, exactNamePrefix+"%").Delete(&models.AnsibleInventory{})
		db.Where("organization_id = ? AND name = ?", org.ID, "default").Delete(&models.AnsibleInventory{})
		db.Where("organization_id = ? AND name = ?", org.ID, "default").Delete(&models.Project{})
	})

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo)
	service := ansiblesvc.NewInventoryService(f.inventoryRepo, orgRepo)
	inventories := NewInventoryHandler(service, f.inventoryRepo, orgRepo, projectRepo, authService, rbacService, nil, nil, repository.NewVCSConnectionRepository(db))
	inventories.SetLevelRefs(levelrefs.New(db))
	hosts := NewHostHandler(service, f.inventoryRepo, authService, rbacService)
	groups := NewGroupHandler(service, f.inventoryRepo, authService, rbacService)

	router := storedAsSentRouter()
	router.POST("/api/v2/organizations/:name/ansible/inventories", inventories.Create)
	router.GET("/api/v2/ansible/inventories/:id", inventories.Get)
	router.PATCH("/api/v2/ansible/inventories/:id", inventories.Update)
	router.POST("/api/v2/ansible/inventories/:id/hosts", hosts.Create)
	router.GET("/api/v2/ansible/hosts/:id", hosts.Get)
	router.PATCH("/api/v2/ansible/hosts/:id", hosts.Update)
	router.POST("/api/v2/ansible/inventories/:id/groups", groups.Create)
	router.GET("/api/v2/ansible/groups/:id", groups.Get)
	router.PATCH("/api/v2/ansible/groups/:id", groups.Update)

	return &exactNumbersWorld{ansibleAuthzFixture: f, router: router, orgID: org.ID, orgName: org.Name, projectID: *inv.ProjectID}
}

// exactKind is one of the three resources whose variables are written by hand.
type exactKind struct {
	name     string // inventory, host, group
	table    string
	jsonType string
	create   func(w *exactNumbersWorld, name, variables string) (path, body string)
	path     func(id string) string
}

var exactKinds = []exactKind{
	{
		name: "inventory", table: "ansible_inventories", jsonType: "ansible-inventories",
		create: func(w *exactNumbersWorld, name, variables string) (string, string) {
			return "/api/v2/organizations/" + w.orgName + "/ansible/inventories",
				`{"data":{"type":"ansible-inventories","attributes":{"name":"` + name + `","variables":` + variables + `},` +
					`"relationships":{"project":{"data":{"type":"projects","id":"` + w.projectID.String() + `"}}}}}`
		},
		path: func(id string) string { return "/api/v2/ansible/inventories/" + id },
	},
	{
		name: "host", table: "ansible_inventory_hosts", jsonType: "ansible-hosts",
		create: func(w *exactNumbersWorld, name, variables string) (string, string) {
			return "/api/v2/ansible/inventories/" + w.inventoryID + "/hosts",
				`{"data":{"type":"ansible-hosts","attributes":{"name":"` + name + `","hostname":"10.91.0.1","variables":` + variables + `}}}`
		},
		path: func(id string) string { return "/api/v2/ansible/hosts/" + id },
	},
	{
		name: "group", table: "ansible_inventory_groups", jsonType: "ansible-groups",
		create: func(w *exactNumbersWorld, name, variables string) (string, string) {
			return "/api/v2/ansible/inventories/" + w.inventoryID + "/groups",
				`{"data":{"type":"ansible-groups","attributes":{"name":"` + name + `","variables":` + variables + `}}}`
		},
		path: func(id string) string { return "/api/v2/ansible/groups/" + id },
	},
}

func (w *exactNumbersWorld) call(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return storedAsSentCall(t, w.router, method, path, w.owner.ID, body)
}

// variablesOf decodes a resource response exactly and returns its id and variables.
func variablesOf(t *testing.T, body []byte) (string, map[string]any) {
	t.Helper()
	var doc struct {
		Data struct {
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := jsonexact.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the response: %v\n%.500s", err, body)
	}
	vars, ok := doc.Data.Attributes["variables"].(map[string]any)
	if !ok {
		t.Fatalf("variables is %T, want an object: %.500s", doc.Data.Attributes["variables"], body)
	}
	display, ok := doc.Data.Attributes["variables-display"].(map[string]any)
	if !ok || len(display) != len(vars) {
		t.Fatalf("variables-display is %v, want the text of each variable of %v", doc.Data.Attributes["variables-display"], vars)
	}
	for name, value := range vars {
		if n, ok := value.(json.Number); ok && display[name] != n.String() {
			t.Errorf("variables-display shows %s as %v, want %s", name, display[name], n)
		}
	}
	return doc.Data.ID, vars
}

// numberText walks a decoded value along a dotted path (array indexes as numbers) and returns
// the json.Number found there.
func numberText(t *testing.T, vars map[string]any, path string) (json.Number, bool) {
	t.Helper()
	var cur any = vars
	for step := range strings.SplitSeq(path, ".") {
		switch c := cur.(type) {
		case map[string]any:
			cur = c[step]
		case []any:
			var i int
			if _, err := fmt.Sscanf(step, "%d", &i); err != nil || i >= len(c) {
				return "", false
			}
			cur = c[i]
		default:
			return "", false
		}
	}
	n, ok := cur.(json.Number)
	return n, ok
}

// wantSpelling checks each path's literal text.
func wantSpelling(t *testing.T, where string, vars map[string]any, want map[string]string) {
	t.Helper()
	for path, text := range want {
		if n, ok := numberText(t, vars, path); !ok || n.String() != text {
			t.Errorf("%s: %s is %v, want the number %s", where, path, n, text)
		}
	}
}

// wantValue checks each path's exact value, whatever its spelling.
func wantValue(t *testing.T, where string, vars map[string]any, want map[string]string) {
	t.Helper()
	for path, text := range want {
		n, ok := numberText(t, vars, path)
		if !ok {
			t.Errorf("%s: %s is not a number in %v", where, path, vars)
			continue
		}
		equal, err := models.EqualVariables(models.InventoryVariables{"v": n}, models.InventoryVariables{"v": json.Number(text)})
		if err != nil || !equal {
			t.Errorf("%s: %s is %s, want the value %s (%v)", where, path, n, text, err)
		}
	}
}

// sqlTexts reads each top-level key of a row's variables by SQL and checks its text and type.
func (w *exactNumbersWorld) wantSQL(t *testing.T, kind exactKind, id string, want map[string]string) {
	t.Helper()
	for key, text := range want {
		var row struct{ Text, Typ string }
		q := fmt.Sprintf(`SELECT variables ->> '%[1]s' AS text, jsonb_typeof(variables -> '%[1]s') AS typ FROM %[2]s WHERE id = ?`, key, kind.table)
		if err := w.db.Raw(q, id).Scan(&row).Error; err != nil {
			t.Fatalf("reading %s %s: %v", kind.name, key, err)
		}
		if row.Text != text || row.Typ != "number" {
			t.Errorf("SQL %s %s = %q (%s), want the number %s", kind.name, key, row.Text, row.Typ, text)
		}
	}
}

// storedRow is comparable: a stored SQL NULL reads as "NULL".
type storedRow struct {
	Variables string
	UpdatedAt string
}

func (w *exactNumbersWorld) stored(t *testing.T, kind exactKind, id string) storedRow {
	t.Helper()
	var row storedRow
	if err := w.db.Raw(fmt.Sprintf(`SELECT COALESCE(variables::text, 'NULL') AS variables, updated_at::text AS updated_at FROM %s WHERE id = ?`, kind.table), id).
		Scan(&row).Error; err != nil {
		t.Fatalf("reading the stored %s: %v", kind.name, err)
	}
	return row
}

func (w *exactNumbersWorld) count(t *testing.T, kind exactKind, name string) int64 {
	t.Helper()
	var n int64
	if err := w.db.Raw(fmt.Sprintf(`SELECT count(*) FROM %s WHERE name = ?`, kind.table), name).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func (w *exactNumbersWorld) createOK(t *testing.T, kind exactKind, variables string) (string, map[string]any) {
	t.Helper()
	path, body := kind.create(w, exactNamePrefix+uuid.NewString()[:8], variables)
	code, resp := w.call(t, http.MethodPost, path, body)
	if code != http.StatusCreated {
		t.Fatalf("create %s = %d, want 201 (%.500s)", kind.name, code, resp)
	}
	return variablesOf(t, resp)
}

func (w *exactNumbersWorld) read(t *testing.T, kind exactKind, id string) map[string]any {
	t.Helper()
	code, resp := w.call(t, http.MethodGet, kind.path(id), "")
	if code != http.StatusOK {
		t.Fatalf("read %s = %d, want 200 (%.500s)", kind.name, code, resp)
	}
	_, vars := variablesOf(t, resp)
	return vars
}

func patchBody(kind exactKind, id, attributes string) string {
	return `{"data":{"type":"` + kind.jsonType + `","id":"` + id + `","attributes":{` + attributes + `}}}`
}

// AC-02: create and a distinct update store and read back exact values, and an update that does
// not send variables, or sends null, leaves them alone.
func TestExactNumbers_HandWritesKeepExactValues(t *testing.T) {
	w := setupExactNumbers(t)
	created := map[string]string{"big": "9007199254740993", "ratio": "1.0", "precise": "0.1234567890123456789"}
	updated := map[string]string{"big": "9007199254740995", "ratio": "2.0", "small": "0.00001230", "kept": "18446744073709551615"}

	for _, kind := range exactKinds {
		t.Run(kind.name, func(t *testing.T) {
			id, vars := w.createOK(t, kind, `{"big": 9007199254740993, "ratio": 1.0, "precise": 0.1234567890123456789}`)
			wantSpelling(t, "create response", vars, created)
			wantSpelling(t, "read after create", w.read(t, kind, id), created)
			w.wantSQL(t, kind, id, created)

			code, resp := w.call(t, http.MethodPatch, kind.path(id), patchBody(kind, id,
				`"variables": {"big": 9007199254740995, "ratio": 2.0, "small": 1.230e-5, "kept": 18446744073709551615}`))
			if code != http.StatusOK {
				t.Fatalf("update = %d, want 200 (%.500s)", code, resp)
			}
			_, vars = variablesOf(t, resp)
			wantValue(t, "update response", vars, updated)
			got := w.read(t, kind, id)
			wantSpelling(t, "read after update", got, updated)
			if _, stale := got["precise"]; stale {
				t.Errorf("read after update still holds precise: %v", got)
			}
			w.wantSQL(t, kind, id, updated)

			before := w.stored(t, kind, id)
			for name, attrs := range map[string]string{
				"without variables": `"description": "touched-` + uuid.NewString()[:6] + `"`,
				"with null":         `"variables": null`,
			} {
				code, resp := w.call(t, http.MethodPatch, kind.path(id), patchBody(kind, id, attrs))
				if code != http.StatusOK {
					t.Fatalf("update %s = %d, want 200 (%.500s)", name, code, resp)
				}
				if after := w.stored(t, kind, id); after.Variables != before.Variables {
					t.Errorf("update %s changed the stored variables: %v -> %v", name, before.Variables, after.Variables)
				}
			}

			code, resp = w.call(t, http.MethodPatch, kind.path(id), patchBody(kind, id, `"variables": {}`))
			if code != http.StatusOK {
				t.Fatalf("update with {} = %d, want 200 (%.500s)", code, resp)
			}
			if after := w.stored(t, kind, id); after.Variables != "{}" {
				t.Errorf("update with {} stored %v, want {}", after.Variables)
			}

			if err := w.db.Exec(fmt.Sprintf(`UPDATE %s SET variables = NULL WHERE id = ?`, kind.table), id).Error; err != nil {
				t.Fatalf("storing SQL NULL: %v", err)
			}
			if got := w.read(t, kind, id); len(got) != 0 {
				t.Errorf("a stored SQL NULL reads as %v, want an empty map", got)
			}
		})
	}
}

// AC-03: a number jsonb cannot store answers 422 on create and update of every kind and writes
// nothing; the boundary values it can store are accepted and read back as jsonb stores them.
func TestExactNumbers_NonStorableNumbersAreRefused(t *testing.T) {
	w := setupExactNumbers(t)
	refused := []string{
		`{"n": 1e131072}`,
		`{"a": {"b": [1e-16384]}}`,
		`{"n": 0e1073741824}`,
		`{"n": 1e9223372036854775808}`, // an exponent past int64 (D-01)
	}
	accepted := []string{"1e131071", "1e-16383", "0e131072", "1.000"}

	wantRefusal := func(t *testing.T, code int, body []byte) {
		t.Helper()
		if code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422 (%.500s)", code, body)
		}
		var doc struct {
			Errors []struct{ Status, Title, Detail string } `json:"errors"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || len(doc.Errors) != 1 {
			t.Fatalf("not a JSON:API errors document with one error: %v\n%s", err, body)
		}
		if e := doc.Errors[0]; e.Status != "422" || e.Title != "Unprocessable Entity" || e.Detail != exactNotStorableDetail {
			t.Errorf("error = %+v, want 422 Unprocessable Entity with %q", e, exactNotStorableDetail)
		}
	}

	for _, kind := range exactKinds {
		t.Run(kind.name, func(t *testing.T) {
			id, _ := w.createOK(t, kind, `{"seed": 1}`)
			for _, vars := range refused {
				t.Run("create "+vars, func(t *testing.T) {
					name := exactNamePrefix + uuid.NewString()[:8]
					path, body := kind.create(w, name, vars)
					code, resp := w.call(t, http.MethodPost, path, body)
					wantRefusal(t, code, resp)
					if n := w.count(t, kind, name); n != 0 {
						t.Errorf("a refused create stored %d row(s)", n)
					}
				})
				t.Run("update "+vars, func(t *testing.T) {
					before := w.stored(t, kind, id)
					code, resp := w.call(t, http.MethodPatch, kind.path(id), patchBody(kind, id, `"variables": `+vars))
					wantRefusal(t, code, resp)
					if after := w.stored(t, kind, id); after != before {
						t.Errorf("a refused update changed the row: %+v -> %+v", before, after)
					}
				})
			}
			for _, literal := range accepted {
				t.Run("accepted "+literal, func(t *testing.T) {
					var stored string
					if err := w.db.Raw(`SELECT ?::jsonb::text`, literal).Scan(&stored).Error; err != nil {
						t.Fatalf("asking the database how it stores %s: %v", literal, err)
					}
					createdID, _ := w.createOK(t, kind, `{"n": `+literal+`}`)
					if n, ok := numberText(t, w.read(t, kind, createdID), "n"); !ok || n.String() != stored {
						t.Errorf("create %s reads back %.40s, want %.40s", literal, n, stored)
					}
					code, resp := w.call(t, http.MethodPatch, kind.path(id), patchBody(kind, id, `"variables": {"n": `+literal+`}`))
					if code != http.StatusOK {
						t.Fatalf("update %s = %d, want 200 (%.500s)", literal, code, resp)
					}
					if n, ok := numberText(t, w.read(t, kind, id), "n"); !ok || n.String() != stored {
						t.Errorf("update %s reads back %.40s, want %.40s", literal, n, stored)
					}
				})
			}
		})
	}

	// An inventory create that names no project uses the organization's default project; without one
	// it answers 400. Here the variables check refuses first, and the create stores no inventory and
	// makes no project.
	t.Run("inventory create without a default project", func(t *testing.T) {
		var defaults int64
		if err := w.db.Model(&models.Project{}).Where("organization_id = ? AND name = ?", w.orgID, "default").Count(&defaults).Error; err != nil {
			t.Fatal(err)
		}
		if defaults != 0 {
			t.Fatalf("the organization already has a default project")
		}
		name := exactNamePrefix + uuid.NewString()[:8]
		code, resp := w.call(t, http.MethodPost, "/api/v2/organizations/"+w.orgName+"/ansible/inventories",
			`{"data":{"type":"ansible-inventories","attributes":{"name":"`+name+`","variables":{"n": 1e131072}}}}`)
		wantRefusal(t, code, resp)
		if err := w.db.Model(&models.Project{}).Where("organization_id = ? AND name = ?", w.orgID, "default").Count(&defaults).Error; err != nil {
			t.Fatal(err)
		}
		if defaults != 0 {
			t.Errorf("a refused inventory create made a default project")
		}
		if n := w.count(t, exactKinds[0], name); n != 0 {
			t.Errorf("a refused inventory create stored %d inventory row(s)", n)
		}
	})
}
