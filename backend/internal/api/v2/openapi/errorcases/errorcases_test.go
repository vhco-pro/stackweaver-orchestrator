// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package errorcases_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
)

// listed is the manifest the tests check against.
func listed(method, path string) bool {
	switch method + " " + path {
	case "POST /api/v2/ansible/inventories/:id/hosts",
		"POST /api/v2/oauth/token",
		"POST /api/registry/:registry/v2/gpg-keys",
		"GET /v1/modules/:namespace",
		"GET /api/v2/ansible/inventories/:id/hosts":
		return true
	}
	return false
}

const hostRoute = "/api/v2/ansible/inventories/:id/hosts"

// validFile returns a case file that meets the contract, with body replacing the default
// body when it is not empty.
func validFile(body string) string {
	if body == "" {
		body = `{"errors":[{"status":"409","title":"Conflict","detail":"The inventory is constructed."}]}`
	}
	return `{"method":"POST","path":"` + hostRoute + `","case":"constructed-inventory",` +
		`"summary":"The inventory is constructed.","status":409,"body":` + body + `}`
}

const validName = "post_api_v2_ansible_inventories_id_hosts.constructed-inventory.json"

func TestFixtureName(t *testing.T) {
	cases := map[string]string{
		"POST " + hostRoute:          "post_api_v2_ansible_inventories_id_hosts.json",
		"GET /":                      "get_root.json",
		"GET /api/v2/files/*path":    "get_api_v2_files_wildcard_path.json",
		"DELETE /api/v2/x/:id/y/:id": "delete_api_v2_x_id_y_id.json",
	}
	for route, want := range cases {
		method, path, _ := strings.Cut(route, " ")
		if got := errorcases.FixtureName(method, path); got != want {
			t.Errorf("FixtureName(%s) = %q, want %q", route, got, want)
		}
	}
	if got := errorcases.CaseFileName("POST", hostRoute, "constructed-inventory"); got != validName {
		t.Errorf("CaseFileName = %q, want %q", got, validName)
	}
}

func TestEligible(t *testing.T) {
	for path, want := range map[string]bool{
		hostRoute:                             true,
		"/api/registry/:registry/v2/gpg-keys": true,
		"/api/v2/vcs-connections/azure-devops/callback": true,
		"/v1/modules/:namespace":                        false,
		"/v2/":                                          false,
		"/auth/session":                                 false,
		"/api/v2/oauth/token":                           false,
		"/api/v2/x/oauth/callback":                      false,
	} {
		if got := errorcases.Eligible(path); got != want {
			t.Errorf("Eligible(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"constructed-inventory": true,
		"a":                     true,
		"a1-b2":                 true,
		strings.Repeat("a", 40): true,
		strings.Repeat("a", 41): false,
		"Bad_Name":              false,
		"-a":                    false,
		"a-":                    false,
		"a--b":                  false,
		"":                      false,
	} {
		if got := errorcases.ValidName(name); got != want {
			t.Errorf("ValidName(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestParseFile feeds the file contract one input per rule AC-06 lists. Each rejection must
// name the file and say which rule broke, and must not echo the file's body or a field path.
func TestParseFile(t *testing.T) {
	const secret = "synthetic-cred-123"
	rejects := []struct {
		name string
		file string
		raw  string
	}{
		{"a value after the object", validName, validFile("") + ` {}`},
		{"not an object", validName, `[]`},
		{"a key spelled differently", validName, strings.Replace(validFile(""), `"summary"`, `"Summary"`, 1)},
		{"a repeated top-level key", validName, strings.Replace(validFile(""), `"status":409,`, `"status":409,"status":409,`, 1)},
		{"a missing field", validName, strings.Replace(validFile(""), `"case":"constructed-inventory",`, ``, 1)},
		{"an extra field", validName, strings.Replace(validFile(""), `"status":409,`, `"status":409,"note":"x",`, 1)},
		{"an empty summary", validName, strings.Replace(validFile(""), `"The inventory is constructed."`, `""`, 1)},
		{"a non-string summary", validName, strings.Replace(validFile(""), `"summary":"The inventory is constructed."`, `"summary":1`, 1)},
		{"status 399", validName, strings.Replace(validFile(""), `"status":409,`, `"status":399,`, 1)},
		{"status 600", validName, strings.Replace(validFile(""), `"status":409,`, `"status":600,`, 1)},
		{"a fractional status", validName, strings.Replace(validFile(""), `"status":409,`, `"status":409.5,`, 1)},
		{"a malformed name", "post_api_v2_ansible_inventories_id_hosts.Bad_Name.json", strings.Replace(validFile(""), `"constructed-inventory"`, `"Bad_Name"`, 1)},
		{"an unlisted route", "post_api_v2_nope.constructed-inventory.json", strings.Replace(validFile(""), hostRoute, "/api/v2/nope", 1)},
		{"a route that is not eligible", "post_api_v2_oauth_token.constructed-inventory.json", strings.Replace(validFile(""), hostRoute, "/api/v2/oauth/token", 1)},
		{"a basename that differs", "post_api_v2_other.constructed-inventory.json", validFile("")},
		{"a body with data and errors", validName, validFile(`{"data":{"id":"` + secret + `"},"errors":[{"status":"409","title":"Conflict"}]}`)},
		{"a body with included", validName, validFile(`{"included":[],"errors":[{"status":"409","title":"Conflict"}]}`)},
		{"a body with links", validName, validFile(`{"links":{},"errors":[{"status":"409","title":"Conflict"}]}`)},
		{"a body without errors", validName, validFile(`{"meta":{}}`)},
		{"an empty errors array", validName, validFile(`{"errors":[]}`)},
		{"an error that is not an object", validName, validFile(`{"errors":["` + secret + `"]}`)},
		{"an error with an empty status", validName, validFile(`{"errors":[{"status":"","title":"Conflict"}]}`)},
		{"an error with status oops", validName, validFile(`{"errors":[{"status":"oops","title":"Conflict"}]}`)},
		{"an error with status 302", validName, validFile(`{"errors":[{"status":"302","title":"Found"}]}`)},
		{"an error with an empty title", validName, validFile(`{"errors":[{"status":"409","title":"","meta":{"token":"` + secret + `"}}]}`)},
		{"an error with a numeric detail", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","detail":5}]}`)},
		{"an error with an empty detail", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","detail":""}]}`)},
		{"an error source without a pointer", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","source":{}}]}`)},
		{"an error source that points nowhere", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","source":{"pointer":"` + secret + `"}}]}`)},
		{"an error source with another member", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","source":{"pointer":"/data","parameter":"` + secret + `"}}]}`)},
		{"an error with an unknown member", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","reason":"` + secret + `"}]}`)},
		{"an error meta that is not an object", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","meta":[]}]}`)},
		{"a repeated member in an error object", validName, validFile(`{"errors":[{"status":"oops","status":"409","title":"Conflict"}]}`)},
		{"a repeated member in the body", validName, validFile(`{"errors":[{"status":"409","title":"Conflict"}],"errors":[{"status":"409","title":"Conflict"}]}`)},
		{"a repeated member in meta", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","meta":{"a":{"` + secret + `":1,"` + secret + `":2}}}]}`)},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			_, err := errorcases.ParseFile(tc.file, []byte(tc.raw), listed)
			if err == nil {
				t.Fatal("accepted, want a rejection")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.file) {
				t.Errorf("message %q does not name the file", msg)
			}
			var ce *errorcases.ContractError
			if !errors.As(err, &ce) || ce.Rule == "" {
				t.Errorf("error %v carries no rule", err)
			}
			if strings.Contains(msg, "synthetic-cred") || strings.Contains(msg, "errors[") {
				t.Errorf("message %q echoes the body or a field path", msg)
			}
		})
	}

	accepts := []struct {
		name string
		file string
		raw  string
	}{
		{"the constructed-inventory case", validName, validFile("")},
		{"an error that points at an attribute", validName, validFile(`{"errors":[{"status":"409","title":"Conflict","source":{"pointer":"/data/attributes/name"}}]}`)},
		{
			"a registry management route", "post_api_registry_registry_v2_gpg-keys.bad-key.json",
			`{"method":"POST","path":"/api/registry/:registry/v2/gpg-keys","case":"bad-key","summary":"s","status":422,` +
				`"body":{"errors":[{"status":"422","title":"Unprocessable Entity","code":"c"}],"meta":{"any":[1,null,{"x":true}]}}}`,
		},
		{
			"meta holding a number outside the float64 range", validName,
			validFile(`{"errors":[{"status":"409","title":"Conflict","meta":{"size":1e400,"":"empty key"}}]}`),
		},
	}
	for _, tc := range accepts {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := errorcases.ParseFile(tc.file, []byte(tc.raw), listed); err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
}

// TestParseFileKeepsExactNumbers checks the loaded body carries numbers at their exact text.
func TestParseFileKeepsExactNumbers(t *testing.T) {
	raw := validFile(`{"errors":[{"status":"409","title":"Conflict","meta":{"count":9007199254740993,"size":1e400}}]}`)
	f, err := errorcases.ParseFile(validName, []byte(raw), listed)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(f.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"9007199254740993", "1e400"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("body %s lost %s", out, want)
		}
	}
	if f.Method != "POST" || f.Path != hostRoute || f.Case != "constructed-inventory" || f.Status != 409 || f.Summary == "" {
		t.Errorf("fields = %+v", f)
	}
}

// TestCheckBody covers the response-side rules the recorder applies before writing.
func TestCheckBody(t *testing.T) {
	for name, raw := range map[string]string{
		"two JSON values":   `{"errors":[{"status":"409","title":"Conflict"}]} {}`,
		"a data body":       `{"data":{"attributes":{"token":"synthetic-cred-123"}}}`,
		"a repeated status": `{"errors":[{"status":"oops","status":"409","title":"Conflict"}]}`,
		"an empty title":    `{"errors":[{"status":"409","title":""}]}`,
		"not JSON":          `nope`,
	} {
		if err := errorcases.CheckBody([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "synthetic-cred") {
			t.Errorf("%s: message %q echoes the body", name, err)
		}
	}
	if err := errorcases.CheckBody([]byte(`{"errors":[{"status":"409","title":"Conflict"}]}`)); err != nil {
		t.Errorf("valid body rejected: %v", err)
	}
}

// TestLoadDir reads a directory: sorted, an absent directory is zero files, and two files for
// one route and case are rejected.
func TestLoadDir(t *testing.T) {
	files, err := errorcases.LoadDir(filepath.Join(t.TempDir(), "missing"), listed)
	if err != nil || len(files) != 0 {
		t.Fatalf("absent directory: files %v, err %v", files, err)
	}

	dir := t.TempDir()
	write := func(name, raw string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(validName, validFile(""))
	second := strings.Replace(validFile(""), `"constructed-inventory"`, `"another"`, 1)
	write("post_api_v2_ansible_inventories_id_hosts.another.json", second)
	write("README.md", "ignored")
	files, err = errorcases.LoadDir(dir, listed)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Case != "another" || files[1].Case != "constructed-inventory" {
		t.Fatalf("files = %+v, want another then constructed-inventory", files)
	}

	write("zz.json", `{}`)
	if _, err := errorcases.LoadDir(dir, listed); err == nil || !strings.Contains(err.Error(), "zz.json") {
		t.Fatalf("a broken file: err %v, want one naming zz.json", err)
	}
}
