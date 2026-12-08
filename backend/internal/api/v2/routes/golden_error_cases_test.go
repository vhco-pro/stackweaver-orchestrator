// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
)

// Named error cases (#1171): one error response a route answers, recorded by the write
// recorder as its own fixture under testdata/golden/errors/cases/, so the generated API
// reference can publish it as a named example under its status.
//
// A case is declared in Go, like a write case, because answering with a given error usually
// needs preparation a fixture cannot write down: a constructed inventory to refuse a host on,
// a connection whose provider refuses. Other features register their own cases with
// registerErrorCases.
//
// No failure message from the case recorder prints a response body, a committed fixture's body
// or a field path (owner rule, 2026-11-21): an unexpected success can carry a credential. The
// write recorder's preparation helpers keep their own messages; they report set-up requests in
// the case's own database copy, never the case's response (owner decision, 2026-11-28).
type errorCase struct {
	// route is "METHOD /path" as gin registers it and the route manifest lists it.
	route string
	// name matches ^[a-z0-9]+(-[a-z0-9]+)*$ and is at most 40 characters.
	name string
	// summary is one sentence a reader of the reference sees.
	summary string
	// status is the status the response must have, from 400 through 599.
	status int
	// prepare readies the case's database copy and returns the request, as a write case does.
	prepare func(t *testing.T, w *writeRun) *http.Request
}

var errorCases []errorCase

func registerErrorCases(cases ...errorCase) { errorCases = append(errorCases, cases...) }

func (ec errorCase) label() string { return ec.route + "/" + ec.name }

// errorCaseProblems checks every declaration, selected or not, before the recorder sets
// anything up.
func errorCaseProblems(cases []errorCase, listed errorcases.Listed) []string {
	var problems []string
	files := map[string][]string{}
	for _, ec := range cases {
		label := ec.label()
		method, path, ok := strings.Cut(ec.route, " ")
		switch {
		case !ok || method == "" || method != strings.ToUpper(method) || !strings.HasPrefix(path, "/"):
			problems = append(problems, label+": the route is not METHOD /path")
			continue
		case !listed(method, path):
			problems = append(problems, label+": the route is not in the route manifest")
		case !errorcases.Eligible(path):
			problems = append(problems, label+": the route is not eligible for named error cases")
		}
		if !errorcases.ValidName(ec.name) {
			problems = append(problems, fmt.Sprintf("%s: the name does not match ^[a-z0-9]+(-[a-z0-9]+)*$ or is longer than %d characters", label, errorcases.MaxNameLength))
		}
		if ec.summary == "" {
			problems = append(problems, label+": the summary is empty")
		}
		if ec.status < 400 || ec.status > 599 {
			problems = append(problems, fmt.Sprintf("%s: the status %d is not from 400 through 599", label, ec.status))
		}
		if ec.prepare == nil {
			problems = append(problems, label+": prepare is nil")
		}
		name := errorcases.CaseFileName(method, path, ec.name)
		files[name] = append(files[name], label)
	}
	for name, labels := range files {
		if len(labels) > 1 {
			problems = append(problems, fmt.Sprintf("%s is the fixture of more than one case: %s", name, strings.Join(labels, ", ")))
		}
	}
	sort.Strings(problems)
	return problems
}

// caseRequest runs a case's preparation. A preparation that returns no request fails the case
// here, before anything reads the request.
func caseRequest(t *testing.T, w *writeRun, ec errorCase) (*http.Request, error) {
	t.Helper()
	req := ec.prepare(t, w)
	if req == nil {
		return nil, fmt.Errorf("%s: prepare returned no request", ec.label())
	}
	return req, nil
}

// caseFixture is a case file as committed: the field order is the file's.
type caseFixture struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	Case    string `json:"case"`
	Summary string `json:"summary"`
	Status  int    `json:"status"`
	Body    any    `json:"body"`
}

// checkCaseResponse checks a case's response, its status first and then its body against the
// case body rules, and returns the normalised body and the file that records it.
func checkCaseResponse(ec errorCase, status int, body []byte) (any, []byte, error) {
	if status != ec.status {
		return nil, nil, fmt.Errorf("%s answered %d, declared %d", ec.label(), status, ec.status)
	}
	if err := errorcases.CheckBody(body); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", ec.label(), err)
	}
	v, err := errorcases.DecodeBody(body)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", ec.label(), err)
	}
	v = normalise(v)
	method, path, _ := strings.Cut(ec.route, " ")
	data, err := json.MarshalIndent(caseFixture{Method: method, Path: path, Case: ec.name, Summary: ec.summary, Status: status, Body: v}, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("%s: marshalling the fixture: %w", ec.label(), err)
	}
	return v, append(data, '\n'), nil
}

// compareCase compares a recorded case file with the committed one, after applying the file
// contract to the committed file.
func compareCase(ec errorCase, name string, committedRaw, recorded []byte, listed errorcases.Listed) error {
	committed, err := errorcases.ParseFile(name, committedRaw, listed)
	if err != nil {
		return err
	}
	got, err := errorcases.ParseFile(name, recorded, listed)
	if err != nil {
		return err
	}
	if committed.Status != got.Status {
		return fmt.Errorf("%s: the committed fixture has status %d, the response %d", ec.label(), committed.Status, got.Status)
	}
	a, errA := json.Marshal(committed.Body)
	b, errB := json.Marshal(got.Body)
	if errA != nil || errB != nil || !bytes.Equal(a, b) {
		return fmt.Errorf("%s: the body differs from %s; re-record with make record-golden-writes and read git diff", ec.label(), name)
	}
	return nil
}

// recordCase runs one case as its own subtest: the request, the status and body checks, then
// the fixture written (with -update) or compared.
func recordCase(t *testing.T, world recorderWorld, ec errorCase, cfg recordConfig) {
	t.Run("case/"+ec.label(), func(t *testing.T) {
		status, body, err := world.sendCase(t, ec)
		if err != nil {
			t.Error(err)
			return
		}
		_, data, err := checkCaseResponse(ec, status, body)
		if err != nil {
			t.Error(err)
			return
		}
		method, path, _ := strings.Cut(ec.route, " ")
		name := errorcases.CaseFileName(method, path, ec.name)
		if _, err := errorcases.ParseFile(name, data, cfg.listed); err != nil {
			t.Error(err)
			return
		}
		if cfg.update {
			if err := world.writeCaseFile(name, data); err != nil {
				t.Errorf("%s: writing %s: %v", ec.label(), name, err)
			}
			return
		}
		raw, err := world.readCaseFile(name)
		if err != nil {
			t.Errorf("%s has no committed fixture %s - run make record-golden-writes", ec.label(), name)
			return
		}
		if err := compareCase(ec, name, raw, data, cfg.listed); err != nil {
			t.Error(err)
		}
	})
}

// goldenCaseDir is where the case fixtures are committed.
var goldenCaseDir = filepath.Join(goldenDir, errorcases.Dir)

func readGoldenCaseFile(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(goldenCaseDir, name)) //nolint:gosec // a fixture name the case derives
}

func writeGoldenCaseFile(name string, data []byte) error {
	if err := os.MkdirAll(goldenCaseDir, 0o750); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(goldenCaseDir, name), data, 0o644) //nolint:gosec // committed fixtures are world-readable
}
