// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Run Command in check mode and diff mode (#1400): what a request asks for is what the job is launched
// as, and a request whose mode cannot be read is refused rather than run for real.
//
// Gated behind `integration`. Cleanup is row-scoped by the shared neighbour fixture. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestRunCommand_'

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// AC-01, AC-03: each mode is off unless the request turns it on.
func TestRunCommand_CheckMode(t *testing.T) {
	f := setupLaunchPolicy(t)
	for _, c := range []struct {
		attrs       map[string]any
		check, diff bool
	}{
		{map[string]any{}, false, false},
		{map[string]any{"check-mode": false, "diff-mode": false}, false, false},
		{map[string]any{"check-mode": true}, true, false},
		{map[string]any{"diff-mode": true}, false, true},
		{map[string]any{"check-mode": true, "diff-mode": true}, true, true},
	} {
		t.Run(fmt.Sprint(c.attrs), func(t *testing.T) {
			c.attrs["project-id"] = f.project
			code, body := f.runCommand(t, f.inventory, c.attrs)
			created := createdResource(t, code, body)
			if got := created.Attributes["job-type"]; got != "adhoc" {
				t.Errorf("job-type = %v, want adhoc", got)
			}
			if got := created.Attributes["check-mode"]; got != c.check {
				t.Errorf("check-mode = %v, want %t", got, c.check)
			}
			if got := created.Attributes["diff-mode"]; got != c.diff {
				t.Errorf("diff-mode = %v, want %t", got, c.diff)
			}
			var stored models.AnsibleJob
			if err := f.db.First(&stored, "id = ?", created.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.CheckMode != c.check || stored.DiffMode != c.diff {
				t.Errorf("stored check mode %t and diff mode %t, want %t and %t", stored.CheckMode, stored.DiffMode, c.check, c.diff)
			}
		})
	}
}

// refusedMode sends the attributes, given as the text of a JSON object, and requires a 400 that points
// at the attribute and creates no job.
func refusedMode(t *testing.T, f *launchPolicyFixture, attribute, attributes string) {
	t.Helper()
	before := f.jobCount(t)
	code, body := f.call(t, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventory.String()+"/actions/run-command",
		`{"data":{"type":"ansible-ad-hoc-commands","attributes":`+attributes+`}}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (%s)", code, body)
	}
	var doc struct {
		Errors []struct {
			Detail string `json:"detail"`
			Source struct {
				Pointer string `json:"pointer"`
			} `json:"source"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Errors) != 1 {
		t.Fatalf("want one error, got %s", body)
	}
	if got, want := doc.Errors[0].Source.Pointer, "/data/attributes/"+attribute; got != want {
		t.Errorf("pointer = %q, want %q", got, want)
	}
	if got := doc.Errors[0].Detail; !strings.Contains(got, attribute) {
		t.Errorf("detail = %q, want it to name %s", got, attribute)
	}
	if after := f.jobCount(t); after != before {
		t.Errorf("the project has %d jobs, want the %d from before the refused request", after, before)
	}
}

// AC-07: encoding/json reads a null into a plain boolean as false, which would run for real a command
// whose sender asked for a dry run.
func TestRunCommand_RefusesANonBooleanMode(t *testing.T) {
	f := setupLaunchPolicy(t)
	for _, attribute := range []string{"check-mode", "diff-mode"} {
		for _, value := range []string{`null`, `"true"`, `""`, `1`} {
			t.Run(attribute+" "+value, func(t *testing.T) {
				refusedMode(t, f, attribute, fmt.Sprintf(`{"module":"ping","project-id":%q,%q:%s}`, f.project, attribute, value))
			})
		}
	}
}

// encoding/json takes the last of a repeated member, so a later false would run for real a command
// whose sender also asked for a dry run, and a later boolean would hide a value that is refused. It
// also matches member names without regard to case, so another spelling is a repeat as well.
func TestRunCommand_RefusesARepeatedMode(t *testing.T) {
	f := setupLaunchPolicy(t)
	for _, attribute := range []string{"check-mode", "diff-mode"} {
		for _, members := range []string{
			`%[1]q:true,%[1]q:false`,
			`%[1]q:false,%[1]q:true`,
			`%[1]q:true,%[1]q:true`,
			`%[1]q:null,%[1]q:false`,
			`%[1]q:"true",%[1]q:false`,
			`%[1]q:true,%[2]q:false`,
		} {
			repeated := fmt.Sprintf(members, attribute, strings.ToUpper(attribute))
			t.Run(repeated, func(t *testing.T) {
				refusedMode(t, f, attribute, fmt.Sprintf(`{"module":"ping","project-id":%q,%s}`, f.project, repeated))
			})
		}
		// encoding/json merges a repeated object into the first one.
		t.Run(attribute+" in a repeated attributes object", func(t *testing.T) {
			refusedMode(t, f, attribute, fmt.Sprintf(`{"module":"ping","project-id":%q,%[2]q:true},"attributes":{%[2]q:false}`, f.project, attribute))
		})
	}
}
