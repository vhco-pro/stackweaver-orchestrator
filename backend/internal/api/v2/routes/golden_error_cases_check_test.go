// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
)

// Tests for named error cases in the write recorder (#1171): the declaration checks (AC-02),
// the response and compare checks (AC-04) and the GOLDEN_WRITE_ONLY filter (AC-17). They drive
// the recorder's entry point against a stub world, so they need no slot.

// stubWorld stands in for the slot: it records which setup steps ran, which requests were sent
// and which fixtures were written.
type stubWorld struct {
	settingsApplied, harnessSeeded, identityAttached bool

	sent       []string // write routes and case labels, in the order sent
	writes     []string // write fixtures saved
	caseWrites []string // case fixture files written
	committed  map[string][]byte

	// caseResponse answers a case's request.
	caseStatus int
	caseBody   string
}

func (s *stubWorld) applySettings(*testing.T)  { s.settingsApplied = true }
func (s *stubWorld) seedHarness(*testing.T)    { s.harnessSeeded = true }
func (s *stubWorld) attachIdentity(*testing.T) { s.identityAttached = true }
func (s *stubWorld) finish(*testing.T, int)    {}

func (s *stubWorld) runWrite(_ *testing.T, wc writeCase) (writeFixture, []byte, bool) {
	s.sent = append(s.sent, wc.route)
	method, path, _ := strings.Cut(wc.route, " ")
	return writeFixture{Method: method, Path: path, Status: http.StatusOK}, nil, true
}

func (s *stubWorld) sendCase(t *testing.T, ec errorCase) (int, []byte, error) {
	if _, err := caseRequest(t, nil, ec); err != nil {
		return 0, nil, err
	}
	s.sent = append(s.sent, ec.route+"/"+ec.name)
	return s.caseStatus, []byte(s.caseBody), nil
}

func (s *stubWorld) saveWrite(_ *testing.T, fx writeFixture) {
	s.writes = append(s.writes, fx.Method+" "+fx.Path)
}

func (s *stubWorld) readCaseFile(name string) ([]byte, error) {
	if raw, ok := s.committed[name]; ok {
		return raw, nil
	}
	return nil, errors.New("no such file")
}

func (s *stubWorld) writeCaseFile(name string, _ []byte) error {
	s.caseWrites = append(s.caseWrites, name)
	return nil
}

// stubListed is the manifest the stub runs check against.
func stubListed(method, path string) bool {
	switch method + " " + path {
	case "POST /api/v2/x/control", "POST /api/v2/ansible/inventories/:id/hosts",
		"GET /api/v2/ansible/inventories/:id/hosts", "POST /api/v2/vcs-connections/azure-devops/callback",
		"POST /api/registry/:registry/v2/gpg-keys", "GET /v1/modules/:namespace",
		"POST /api/v2/x/a_b", "POST /api/v2/x/a/b", "POST /api/v2/other":
		return true
	}
	return false
}

func anyRequest(*testing.T, *writeRun) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/api/v2/x", nil)
}

const conflictBody = `{"errors":[{"status":"409","title":"Conflict","detail":"constructed"}]}`

func validCase(route, name string) errorCase {
	return errorCase{route: route, name: name, summary: "A summary.", status: 409, prepare: anyRequest}
}

// TestErrorCaseDeclarationChecks covers AC-02: every invalid declaration is rejected, naming
// it, before any setup step, request or fixture, including one the filter would leave out.
func TestErrorCaseDeclarationChecks(t *testing.T) {
	controlWrite := writeCase{route: "POST /api/v2/x/control", prepare: anyRequest}
	controlCase := validCase("POST /api/v2/ansible/inventories/:id/hosts", "control")
	only := "^POST /api/v2/(x/control|ansible/inventories/:id/hosts)$"

	invalid := []struct {
		label string
		cases []errorCase
		want  string // a piece of the failure that names the declaration
	}{
		{"status 399", []errorCase{{route: "POST /api/v2/other", name: "low", summary: "s", status: 399, prepare: anyRequest}}, "POST /api/v2/other/low"},
		{"status 600", []errorCase{{route: "POST /api/v2/other", name: "high", summary: "s", status: 600, prepare: anyRequest}}, "POST /api/v2/other/high"},
		{"a malformed name", []errorCase{validCase("POST /api/v2/other", "Bad_Name")}, "POST /api/v2/other/Bad_Name"},
		{"a 41-character name", []errorCase{validCase("POST /api/v2/other", strings.Repeat("a", 41))}, strings.Repeat("a", 41)},
		{"an empty summary", []errorCase{{route: "POST /api/v2/other", name: "nosummary", status: 409, prepare: anyRequest}}, "POST /api/v2/other/nosummary"},
		{"a nil prepare", []errorCase{{route: "POST /api/v2/other", name: "noprepare", summary: "s", status: 409}}, "POST /api/v2/other/noprepare"},
		{"an unlisted route", []errorCase{validCase("POST /api/v2/unlisted", "x")}, "POST /api/v2/unlisted/x"},
		{"a route that is not eligible", []errorCase{validCase("GET /v1/modules/:namespace", "x")}, "GET /v1/modules/:namespace/x"},
		{"two declarations with one basename", []errorCase{validCase("POST /api/v2/x/a_b", "dup"), validCase("POST /api/v2/x/a/b", "dup")}, "post_api_v2_x_a_b.dup.json"},
	}
	for _, tc := range invalid {
		t.Run(tc.label, func(t *testing.T) {
			world := &stubWorld{caseStatus: 409, caseBody: conflictBody}
			err := recordWrites(t, world, recordConfig{
				writes: []writeCase{controlWrite}, named: map[string]namedWrite{},
				cases:  append([]errorCase{controlCase}, tc.cases...),
				listed: stubListed, only: only, update: true,
			})
			if err == nil {
				t.Fatal("the run was not refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("refusal %q does not name %q", err, tc.want)
			}
			if world.settingsApplied || world.harnessSeeded || world.identityAttached {
				t.Errorf("a setup step ran: settings %v, harness %v, identity %v", world.settingsApplied, world.harnessSeeded, world.identityAttached)
			}
			if len(world.sent) != 0 || len(world.writes) != 0 || len(world.caseWrites) != 0 {
				t.Errorf("sent %v, wrote %v and %v", world.sent, world.writes, world.caseWrites)
			}
		})
	}

	t.Run("valid declarations reach the sender and the writers", func(t *testing.T) {
		world := &stubWorld{caseStatus: 409, caseBody: conflictBody}
		accepted := []errorCase{
			controlCase,
			{route: "POST /api/v2/other", name: "lowest", summary: "s", status: 400, prepare: anyRequest},
			{route: "POST /api/v2/other", name: "highest", summary: "s", status: 599, prepare: anyRequest},
			validCase("POST /api/v2/other", strings.Repeat("a", 40)),
			validCase("POST /api/registry/:registry/v2/gpg-keys", "bad-key"),
		}
		err := recordWrites(t, world, recordConfig{
			writes: []writeCase{controlWrite}, named: map[string]namedWrite{},
			cases: accepted, listed: stubListed, only: only, update: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !world.settingsApplied || !world.harnessSeeded || !world.identityAttached {
			t.Error("a setup step did not run")
		}
		slices.Sort(world.sent)
		if want := []string{"POST /api/v2/ansible/inventories/:id/hosts/control", "POST /api/v2/x/control"}; !slices.Equal(world.sent, want) {
			t.Errorf("sent %v, want %v", world.sent, want)
		}
		if len(world.writes) != 1 || len(world.caseWrites) != 1 {
			t.Errorf("wrote %v and %v, want one of each", world.writes, world.caseWrites)
		}
	})
}

// TestErrorCaseResponseChecks covers AC-04: each failure is reported with exactly the message
// the test expects, naming only statuses, the rule, the case or the file.
func TestErrorCaseResponseChecks(t *testing.T) {
	const route = "POST /api/v2/ansible/inventories/:id/hosts"
	ec := validCase(route, "constructed-inventory")
	file := errorcases.CaseFileName("POST", "/api/v2/ansible/inventories/:id/hosts", "constructed-inventory")
	committed := func(status int, body string) []byte {
		return []byte(`{"method":"POST","path":"/api/v2/ansible/inventories/:id/hosts","case":"constructed-inventory",` +
			`"summary":"A summary.","status":` + strconv.Itoa(status) + `,"body":` + body + `}`)
	}

	responses := []struct {
		label  string
		status int
		body   string
		want   string
	}{
		{
			"an unexpected success", 200, `{"data":{"attributes":{"token":"synthetic-cred-123"}}}`,
			"POST /api/v2/ansible/inventories/:id/hosts/constructed-inventory answered 200, declared 409",
		},
		{
			"two JSON values", 409, `{"errors":[{"status":"409","title":"Conflict","detail":"synthetic-cred-456"}]} {}`,
			"POST /api/v2/ansible/inventories/:id/hosts/constructed-inventory: error body breaks the case body rules: the content holds more than one JSON value",
		},
		{
			"an empty title", 409, `{"errors":[{"status":"409","title":"","meta":{"token":"synthetic-cred-789"}}]}`,
			"POST /api/v2/ansible/inventories/:id/hosts/constructed-inventory: error body breaks the case body rules: an error's title is not a non-empty string",
		},
		{
			"a repeated status", 409, `{"errors":[{"status":"oops","status":"409","title":"Conflict"}]}`,
			"POST /api/v2/ansible/inventories/:id/hosts/constructed-inventory: error body breaks the case body rules: an object repeats a member name",
		},
	}
	for _, tc := range responses {
		t.Run(tc.label, func(t *testing.T) {
			_, _, err := checkCaseResponse(ec, tc.status, []byte(tc.body))
			assertMessage(t, err, tc.want)
		})
	}

	_, data, err := checkCaseResponse(ec, 409, []byte(conflictBody))
	if err != nil {
		t.Fatal(err)
	}
	compares := []struct {
		label string
		raw   []byte
		want  string
	}{
		{
			"a committed fixture with another status", committed(422, `{"errors":[{"status":"422","title":"Unprocessable Entity","detail":"synthetic-cred-000"}]}`),
			"POST /api/v2/ansible/inventories/:id/hosts/constructed-inventory: the committed fixture has status 422, the response 409",
		},
		{
			"a committed fixture breaking the contract", committed(200, `{"data":{}}`),
			file + " breaks the error case file contract: status is not an integer from 400 through 599",
		},
		{
			"a committed fixture whose body differs", committed(409, `{"errors":[{"status":"409","title":"Conflict","detail":"constructed","meta":{"synthetic-cred-key":1}}]}`),
			"POST /api/v2/ansible/inventories/:id/hosts/constructed-inventory: the body differs from " + file + "; re-record with make record-golden-writes and read git diff",
		},
	}
	for _, tc := range compares {
		t.Run(tc.label, func(t *testing.T) {
			assertMessage(t, compareCase(ec, file, tc.raw, data, stubListed), tc.want)
		})
	}
	if err := compareCase(ec, file, committed(409, conflictBody), data, stubListed); err != nil {
		t.Errorf("an identical committed fixture: %v", err)
	}

	t.Run("a nil request", func(t *testing.T) {
		nilPrepare := ec
		nilPrepare.prepare = func(*testing.T, *writeRun) *http.Request { return nil }
		_, err := caseRequest(t, nil, nilPrepare)
		assertMessage(t, err, "POST /api/v2/ansible/inventories/:id/hosts/constructed-inventory: prepare returned no request")
	})
}

func assertMessage(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no failure, want %q", want)
	}
	if err.Error() != want {
		t.Errorf("message %q\nwant    %q", err, want)
	}
	if strings.Contains(err.Error(), "synthetic-cred") || strings.Contains(err.Error(), "errors[") {
		t.Errorf("message %q holds a body or a field path", err)
	}
}

// TestErrorCaseFilter covers AC-17.
func TestErrorCaseFilter(t *testing.T) {
	others := []writeCase{{route: "POST /api/v2/x/control", prepare: anyRequest}, {route: "POST /api/v2/other", prepare: anyRequest}}

	t.Run("a route with only a case", func(t *testing.T) {
		world := &stubWorld{caseStatus: 409, caseBody: conflictBody}
		err := recordWrites(t, world, recordConfig{
			writes: others, named: map[string]namedWrite{},
			cases:  []errorCase{validCase("GET /api/v2/ansible/inventories/:id/hosts", "read-case")},
			listed: stubListed, only: "^GET /api/v2/ansible/inventories/:id/hosts$", update: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{errorcases.CaseFileName("GET", "/api/v2/ansible/inventories/:id/hosts", "read-case")}
		if !slices.Equal(world.caseWrites, want) || len(world.writes) != 0 {
			t.Errorf("wrote %v and %v, want only %v", world.caseWrites, world.writes, want)
		}
	})

	t.Run("a route with a case and a write exclusion", func(t *testing.T) {
		const route = "POST /api/v2/vcs-connections/azure-devops/callback"
		world := &stubWorld{caseStatus: 409, caseBody: conflictBody}
		err := recordWrites(t, world, recordConfig{
			writes: others, named: map[string]namedWrite{route: {reason: needsOutsideSystem, detail: "d"}},
			cases:  []errorCase{validCase(route, "callback-case")},
			listed: stubListed, only: "^POST /api/v2/vcs-connections/azure-devops/callback$", update: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(world.writes, []string{route}) || len(world.caseWrites) != 1 {
			t.Errorf("wrote %v and %v, want the exclusion and the case", world.writes, world.caseWrites)
		}
	})

	t.Run("a malformed expression", func(t *testing.T) {
		world := &stubWorld{caseStatus: 409, caseBody: conflictBody}
		err := recordWrites(t, world, recordConfig{writes: others, named: map[string]namedWrite{}, listed: stubListed, only: "(", update: true})
		if err == nil {
			t.Fatal("a malformed expression was accepted")
		}
		if world.settingsApplied || len(world.writes) != 0 || len(world.caseWrites) != 0 {
			t.Errorf("setup %v, wrote %v and %v", world.settingsApplied, world.writes, world.caseWrites)
		}
	})
}
