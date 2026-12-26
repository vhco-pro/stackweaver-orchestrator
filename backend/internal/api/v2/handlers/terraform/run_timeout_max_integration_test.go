// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/settings"
)

// Every route that writes a workspace's time limit accepts up to the operator's maximum and refuses
// more, naming it (#1618, AC-06).
// runTimeoutCeilings are the operator's maximum as it is set, in seconds and as a refusal names it.
// Unset is 24 hours.
var runTimeoutCeilings = []struct {
	env     string
	seconds int
	named   string
}{{"", 86400, "86400 (24 hours)"}, {"172800", 172800, "172800 (48 hours)"}}

// Every route that writes a limit accepts the maximum and refuses more, at the attribute (AC-06).
func TestRunTimeoutMaximum_EveryRoute(t *testing.T) {
	f := setupWorkspacePools(t)
	id, name, _ := f.create(t, nil)
	for _, r := range []struct {
		name, method, path string
		create             bool
		want               int
	}{
		{"create", http.MethodPost, "/api/v2/organizations/" + f.orgName + "/workspaces", true, http.StatusCreated},
		{"update by name", http.MethodPatch, "/api/v2/organizations/" + f.orgName + "/workspaces/" + name, false, http.StatusOK},
		{"update by id", http.MethodPatch, "/api/v2/workspaces/" + id, false, http.StatusOK},
	} {
		for _, limit := range runTimeoutCeilings {
			t.Run(r.name+", up to "+limit.named, func(t *testing.T) {
				t.Setenv(settings.EnvRunTimeoutMax, limit.env)
				send := func(seconds int) (int, string) {
					attrs := map[string]any{"run-timeout": seconds}
					if r.create {
						attrs["name"], attrs["project-id"] = "maxlimit-"+uuid.NewString()[:8], f.projectID.String()
					}
					rec := f.send(t, r.method, r.path, attrs)
					return rec.Code, rec.Body.String()
				}
				for _, refused := range []int{limit.seconds + 1, -1} {
					if code, body := send(refused); code != http.StatusUnprocessableEntity || !strings.Contains(body, limit.named) || !strings.Contains(body, `"source":{"pointer":"/data/attributes/run-timeout"}`) {
						t.Errorf("%d seconds = %d, want a 422 at run-timeout naming %s (%s)", refused, code, limit.named, body)
					}
				}
				if code, body := send(limit.seconds); code != r.want || !strings.Contains(body, fmt.Sprintf(`"run-timeout":%d`, limit.seconds)) {
					t.Errorf("%d seconds = %d, want %d and the value stored (%s)", limit.seconds, code, r.want, body)
				}
			})
		}
	}
}
