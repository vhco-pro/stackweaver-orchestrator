// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package errorcases holds the file contract for named error cases: the committed fixtures
// under testdata/golden/errors/cases/ that record one error response a route answers, so the
// generated API reference can publish each as a named example under its status.
//
// The golden write recorder writes these files and the OpenAPI generator reads them; both
// check them through this package, so a file one accepts the other accepts too.
//
// No error this package returns carries a body value or a field path: a body can hold a
// credential, and the message names only the file and the rule it breaks.
package errorcases

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Dir is the directory the case files live in, relative to the golden fixture directory.
const Dir = "errors/cases"

// MaxNameLength is the longest case name.
const MaxNameLength = 40

var namePattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// File is one committed case file.
type File struct {
	Method  string
	Path    string
	Case    string
	Summary string
	Status  int
	// Body is the recorded body, decoded with json.Number so numbers keep their exact text.
	Body any
}

// ContractError says which rule a file or body breaks. File is empty for a response body.
type ContractError struct {
	File string
	Rule string
}

func (e *ContractError) Error() string {
	if e.File == "" {
		return "error body breaks the case body rules: " + e.Rule
	}
	return fmt.Sprintf("%s breaks the error case file contract: %s", e.File, e.Rule)
}

// Listed reports whether a route is in the route manifest.
type Listed func(method, path string) bool

// Eligible reports whether a route path may carry named error cases: every path except the
// ones the golden harness exempts from the JSON:API error envelope, the bare registry
// protocol (/v1/, /v2/), the auth proxy (/auth/) and the OAuth endpoints (/oauth/).
func Eligible(path string) bool {
	return !strings.HasPrefix(path, "/v1/") &&
		!strings.HasPrefix(path, "/v2/") &&
		!strings.HasPrefix(path, "/auth/") &&
		!strings.Contains(path, "/oauth/")
}

// FixtureName turns a method and route pattern into the golden harness's per-route fixture
// file name.
func FixtureName(method, routePath string) string {
	p := strings.TrimPrefix(routePath, "/")
	p = strings.ReplaceAll(p, "/", "_")
	p = strings.ReplaceAll(p, ":", "")
	p = strings.ReplaceAll(p, "*", "wildcard_")
	if p == "" {
		p = "root"
	}
	return fmt.Sprintf("%s_%s.json", strings.ToLower(method), p)
}

// CaseFileName is the file name of a route's named case: the route's fixture name without
// .json, then the case name.
func CaseFileName(method, routePath, name string) string {
	return strings.TrimSuffix(FixtureName(method, routePath), ".json") + "." + name + ".json"
}

// ValidName reports whether name is a valid case name.
func ValidName(name string) bool {
	return len(name) <= MaxNameLength && namePattern.MatchString(name)
}

// CheckBody applies the case body rules to a raw response body: exactly one JSON value, no
// member name repeated in any object, and the JSON:API error shape the server's error writer
// emits.
func CheckBody(raw []byte) error {
	v, rule := decodeOne(raw)
	if rule == "" {
		rule = bodyRule(v)
	}
	if rule != "" {
		return &ContractError{Rule: rule}
	}
	return nil
}

// DecodeBody decodes a body that passed CheckBody, with numbers at their exact text.
func DecodeBody(raw []byte) (any, error) {
	v, rule := decodeOne(raw)
	if rule != "" {
		return nil, &ContractError{Rule: rule}
	}
	return v, nil
}

var topLevelKeys = []string{"method", "path", "case", "summary", "status", "body"}

// ParseFile applies the file contract to one case file named name (its base name).
func ParseFile(name string, raw []byte, listed Listed) (File, error) {
	fail := func(rule string) (File, error) { return File{}, &ContractError{File: name, Rule: rule} }

	v, rule := decodeOne(raw)
	if rule != "" {
		return fail(rule)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return fail("the file is not a JSON object")
	}
	for _, k := range topLevelKeys {
		if _, ok := obj[k]; !ok {
			return fail(fmt.Sprintf("the field %q is missing", k))
		}
	}
	if len(obj) != len(topLevelKeys) {
		return fail("the file has a field other than method, path, case, summary, status and body")
	}

	var f File
	if f.Method, ok = obj["method"].(string); !ok || f.Method == "" {
		return fail("method is not a non-empty string")
	}
	if f.Path, ok = obj["path"].(string); !ok || f.Path == "" {
		return fail("path is not a non-empty string")
	}
	if !listed(f.Method, f.Path) {
		return fail("the route is not in the route manifest")
	}
	if !Eligible(f.Path) {
		return fail("the route is not eligible for named error cases")
	}
	if f.Case, ok = obj["case"].(string); !ok || !ValidName(f.Case) {
		return fail(fmt.Sprintf("case does not match %s or is longer than %d characters", namePattern, MaxNameLength))
	}
	if f.Summary, ok = obj["summary"].(string); !ok || f.Summary == "" {
		return fail("summary is not a non-empty string")
	}
	status, ok := statusOf(obj["status"])
	if !ok {
		return fail("status is not an integer from 400 through 599")
	}
	f.Status = status
	if rule := bodyRule(obj["body"]); rule != "" {
		return fail(rule)
	}
	f.Body = obj["body"]
	if want := CaseFileName(f.Method, f.Path, f.Case); name != want {
		return fail("the file name is not the one its method, path and case give")
	}
	return f, nil
}

// LoadDir reads every .json file in dir, in sorted order, through ParseFile. A directory that
// does not exist holds zero cases: Git keeps no empty directory, so a tree with no case has
// none.
func LoadDir(dir string, listed Listed) ([]File, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading error cases: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	files := make([]File, 0, len(names))
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n)) //nolint:gosec // a file of the caller's fixture directory
		if err != nil {
			return nil, fmt.Errorf("reading error case %s: %w", n, err)
		}
		f, err := ParseFile(n, raw, listed)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

// statusOf accepts an integer JSON number from 400 through 599.
func statusOf(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(n.String())
	if err != nil || i < 400 || i > 599 {
		return 0, false
	}
	return i, true
}

// bodyRule returns the case body rule v breaks, or "".
func bodyRule(v any) string {
	body, ok := v.(map[string]any)
	if !ok {
		return "the body is not a JSON object"
	}
	for k := range body {
		if k != "errors" && k != "meta" {
			return "the body has a member other than errors and meta"
		}
	}
	if m, present := body["meta"]; present {
		if _, ok := m.(map[string]any); !ok {
			return "the body's meta is not an object"
		}
	}
	errs, ok := body["errors"].([]any)
	if !ok || len(errs) == 0 {
		return "the body has no errors array with at least one error"
	}
	for _, el := range errs {
		if rule := errorObjectRule(el); rule != "" {
			return rule
		}
	}
	return ""
}

func errorObjectRule(v any) string {
	obj, ok := v.(map[string]any)
	if !ok {
		return "an error is not a JSON object"
	}
	for k := range obj {
		switch k {
		case "status", "title", "code", "detail", "source", "meta":
		default:
			return "an error has a member other than status, title, code, detail, source and meta"
		}
	}
	status, _ := obj["status"].(string)
	if n, err := strconv.Atoi(status); len(status) != 3 || err != nil || n < 400 || n > 599 {
		return "an error's status is not a string of three digits from 400 through 599"
	}
	if title, _ := obj["title"].(string); title == "" {
		return "an error's title is not a non-empty string"
	}
	for _, k := range []string{"code", "detail"} {
		if s, present := obj[k]; present {
			if str, _ := s.(string); str == "" {
				return fmt.Sprintf("an error's %s is present but not a non-empty string", k)
			}
		}
	}
	if s, present := obj["source"]; present {
		source, _ := s.(map[string]any)
		if pointer, _ := source["pointer"].(string); len(source) != 1 || !strings.HasPrefix(pointer, "/") {
			return "an error's source is not an object with a pointer into the request and nothing else"
		}
	}
	if m, present := obj["meta"]; present {
		if _, ok := m.(map[string]any); !ok {
			return "an error's meta is not an object"
		}
	}
	if s, present := obj["source"]; present {
		source, _ := s.(map[string]any)
		if pointer, _ := source["pointer"].(string); len(source) != 1 || !strings.HasPrefix(pointer, "/data/") {
			return "an error's source is not a pointer into the request's data"
		}
	}
	return ""
}

// decodeOne decodes exactly one JSON value with exact numbers, rejecting a repeated member
// name in any object. It returns the rule broken, or "".
func decodeOne(raw []byte) (any, string) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := readValue(dec)
	if err != nil {
		var dup errDuplicate
		if errors.As(err, &dup) {
			return nil, "an object repeats a member name"
		}
		return nil, "the content is not valid JSON"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, "the content holds more than one JSON value"
	}
	return v, ""
}

type errDuplicate struct{}

func (errDuplicate) Error() string { return "repeated member name" }

// readValue reads one value token by token, so a repeated member name is seen rather than
// silently overwritten as a map decode would.
func readValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, seen := obj[k]; seen {
					return nil, errDuplicate{}
				}
				val, err := readValue(dec)
				if err != nil {
					return nil, err
				}
				obj[k] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := readValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, errors.New("unexpected delimiter")
	default:
		return t, nil
	}
}
