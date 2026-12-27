// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
)

func templates(r *gin.Engine) []string {
	var out []string
	for _, route := range r.Routes() {
		out = append(out, route.Path)
	}
	return out
}

// requestEverything sends requests of every sort, with the names of things in their paths.
func requestEverything(t *testing.T, get func(method, path string) int, names []string) {
	t.Helper()
	for _, name := range append([]string{"acme", "0b9f7f0e-3d0c-4d8e-9a55-0c2f6f1f8a11"}, names...) {
		for _, path := range []string{"/measured/" + name, "/measured/" + name + "/", "/measured/" + name + "/panics", "/nothing/" + name, "/api/v2/organizations/" + name, "/api/v2/organizations/" + name + "/workspaces?search=" + name} {
			get(http.MethodGet, path)
		}
		get("PROPFIND", "/measured/"+name)
		get(http.MethodDelete, "/api/v2/organizations/"+name)
	}
}

func TestLabels_NameNothingOfACustomer(t *testing.T) {
	m, r, srv := measuredAPI(t)
	requestEverything(t, func(method, path string) int { return request(t, srv, method, path) }, nil)
	for _, p := range metricstest.LabelProblems(metricstest.Scrape(t, m.Handler()), templates(r), []string{"acme"}) {
		t.Error(p)
	}
}

// TestLabels_TheTableIsComplete: a metric that no test makes a series of is still found, by its name
// in the source.
func TestLabels_TheTableIsComplete(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if text, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(text, "stackweaver_") {
					named[text] = true
				}
			}
			return true
		})
	}
	if got, want := slices.Sorted(maps.Keys(named)), slices.Sorted(maps.Keys(metricstest.ServedLabels)); !slices.Equal(got, want) {
		t.Errorf("the package names the metrics\n%v\nand the table has\n%v", got, want)
	}
}

// TestLabels_TheGuardFindsWhatItIsFor: what somebody could add by mistake is refused, and what the API
// serves is not.
func TestLabels_TheGuardFindsWhatItIsFor(t *testing.T) {
	routes := []string{"/api/v2/organizations/:name"}
	for _, tc := range []struct {
		name, exposition string
		refused          bool
	}{
		{"a route's template", `stackweaver_http_requests_total{method="GET",route="/api/v2/organizations/:name",code="200"} 1`, false},
		{"no route", `stackweaver_http_requests_total{method="GET",route="unmatched",code="404"} 1`, false},
		{"a collector's own label", `go_info{version="go1.27.5"} 1`, false},
		{"a raw path", `stackweaver_http_requests_total{method="GET",route="/api/v2/organizations/acme",code="200"} 1`, true},
		{"a raw path of an unknown name", `stackweaver_http_requests_total{method="GET",route="/api/v2/organizations/other",code="200"} 1`, true},
		{"a method somebody made up", `stackweaver_http_requests_total{method="ACME",route="unmatched",code="404"} 1`, true},
		{"a status that is none", `stackweaver_http_requests_total{method="GET",route="unmatched",code="0"} 1`, true},
		{"a UUID in a standard metric", `go_info{version="0b9f7f0e-3d0c-4d8e-9a55-0c2f6f1f8a11"} 1`, true},
		{"a seeded name in a standard metric", `go_sql_open_connections{db_name="seeded-org"} 1`, true},
		{"a label more", `stackweaver_launchers{kind="hosted",status="online",organization="x"} 1`, true},
		{"a label less", `stackweaver_launchers{kind="hosted"} 1`, true},
		{"a value outside its set", `stackweaver_work{kind="tofu_run",state="waiting",capacity="gpu"} 1`, true},
		{"a metric that is not in the table", `stackweaver_runs_total 1`, true},
		{"a metric of another library", `redis_pool_size 1`, true},
		{"a name in the help", "# HELP stackweaver_launcher_slots_configured Slots of seeded-org.\n" + `stackweaver_launcher_slots_configured{kind="hosted"} 1`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems := metricstest.LabelProblems(metricstest.Parse(t, strings.NewReader(tc.exposition+"\n")), routes, []string{"seeded-org"})
			if refused := len(problems) > 0; refused != tc.refused {
				t.Errorf("refused: %t, want %t: %v", refused, tc.refused, problems)
			}
		})
	}
}
