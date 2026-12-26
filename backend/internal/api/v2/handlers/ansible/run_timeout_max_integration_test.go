// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/settings"
)

// Every route that writes a job template's or an inventory source's time limit accepts up to the
// operator's maximum and refuses more, naming it (#1618, AC-06).
// runTimeoutCeilings are the operator's maximum as it is set, in seconds and as a refusal names it.
// Unset is 24 hours.
var runTimeoutCeilings = []struct {
	env     string
	seconds int
	named   string
}{{"", 86400, "86400 (24 hours)"}, {"172800", 172800, "172800 (48 hours)"}}

// Every route that writes a limit accepts the maximum and refuses more, at the attribute (AC-06).
func TestRunTimeoutMaximum_EveryRoute(t *testing.T) {
	f := setupNeighbourScope(t)
	createSource, updateSource := f.sourcePaths()
	template := func(attrs map[string]any, relationships map[string]string) string {
		return neighbourDocument(t, "ansible-job-templates", attrs, relationships, nil)
	}
	for _, r := range []struct {
		name, method, path, attr string
		document                 func(attrs map[string]any) string
		want                     int
	}{
		{"create a job template", http.MethodPost, "/api/v2/organizations/" + f.orgName + "/ansible/job-templates", "timeout-seconds", func(attrs map[string]any) string {
			attrs["name"] = neighbourName()["name"]
			return template(attrs, f.own("", ""))
		}, http.StatusCreated},
		{"update a job template", http.MethodPatch, "/api/v2/ansible/job-templates/" + f.template.String(), "timeout-seconds", func(attrs map[string]any) string {
			return template(attrs, nil)
		}, http.StatusOK},
		{"create an inventory source", http.MethodPost, createSource, "sync-timeout", func(attrs map[string]any) string {
			attrs["name"], attrs["source-type"] = neighbourName()["name"], "aws"
			return sourceDocument(t, attrs)
		}, http.StatusCreated},
		{"update an inventory source", http.MethodPatch, updateSource, "sync-timeout", func(attrs map[string]any) string {
			return sourceDocument(t, attrs)
		}, http.StatusOK},
	} {
		for _, limit := range runTimeoutCeilings {
			t.Run(r.name+", up to "+limit.named, func(t *testing.T) {
				t.Setenv(settings.EnvRunTimeoutMax, limit.env)
				send := func(seconds int) (int, string) {
					code, body := f.call(t, r.method, r.path, r.document(map[string]any{r.attr: seconds}))
					return code, string(body)
				}
				for _, refused := range []int{limit.seconds + 1, -1} {
					if code, body := send(refused); code != http.StatusUnprocessableEntity || !strings.Contains(body, limit.named) || !strings.Contains(body, `"source":{"pointer":"/data/attributes/`+r.attr+`"}`) {
						t.Errorf("%d seconds = %d, want a 422 at %s naming %s (%s)", refused, code, r.attr, limit.named, body)
					}
				}
				if code, body := send(limit.seconds); code != r.want || !strings.Contains(body, fmt.Sprintf(`%q:%d`, r.attr, limit.seconds)) {
					t.Errorf("%d seconds = %d, want %d and the value stored (%s)", limit.seconds, code, r.want, body)
				}
			})
		}
	}
}
