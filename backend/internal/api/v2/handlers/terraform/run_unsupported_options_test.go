// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/go-tfe"
)

// goTFERunDocument returns the body go-tfe sends for the options, so these cases hold the wire
// form the Terraform and OpenTofu CLIs produce rather than a hand-written copy of it.
func goTFERunDocument(t *testing.T, opts tfe.RunCreateOptions) string {
	t.Helper()
	bodies := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("reading go-tfe's body: %v", err)
			}
			select {
			case bodies <- string(raw):
			default: // go-tfe sent it again; the first is enough
			}
			w.WriteHeader(http.StatusUnprocessableEntity)
		}
	}))
	defer srv.Close()
	client, err := tfe.NewClient(&tfe.Config{Address: srv.URL, Token: "t", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("go-tfe client: %v", err)
	}
	opts.Workspace = &tfe.Workspace{ID: "ws-abc"}
	if _, err := client.Runs.Create(t.Context(), opts); err == nil {
		t.Fatal("the stub answers 422, so go-tfe must return an error")
	}
	select {
	case body := <-bodies:
		return body
	default:
		t.Fatal("go-tfe sent no run-create body")
		return ""
	}
}

func TestUnsupportedRunOptions(t *testing.T) {
	tests := []struct {
		name string
		opts tfe.RunCreateOptions
		want []string // substrings of the detail; none means the run is accepted
	}{
		{name: "workspace only"},
		{
			name: "what a plain CLI apply sends",
			opts: tfe.RunCreateOptions{Refresh: tfe.Bool(true), AutoApply: tfe.Bool(true), SavePlan: tfe.Bool(false), Variables: []*tfe.RunVariable{}},
		},
		{name: "refresh-only false", opts: tfe.RunCreateOptions{RefreshOnly: tfe.Bool(false)}},
		{name: "allow-config-generation false", opts: tfe.RunCreateOptions{AllowConfigGeneration: tfe.Bool(false)}},
		{name: "target", opts: tfe.RunCreateOptions{TargetAddrs: []string{"null_resource.a"}}, want: []string{"target-addrs (-target)"}},
		{name: "replace", opts: tfe.RunCreateOptions{ReplaceAddrs: []string{"null_resource.a"}}, want: []string{"replace-addrs (-replace)"}},
		{name: "refresh-only", opts: tfe.RunCreateOptions{RefreshOnly: tfe.Bool(true)}, want: []string{"refresh-only (-refresh-only)"}},
		{name: "no refresh", opts: tfe.RunCreateOptions{Refresh: tfe.Bool(false)}, want: []string{"refresh false (-refresh=false)"}},
		{
			name: "variables",
			opts: tfe.RunCreateOptions{Variables: []*tfe.RunVariable{{Key: "env", Value: `"prod"`}}},
			want: []string{"variables (-var, -var-file, TF_VAR_ environment variables)"},
		},
		{name: "invoke", opts: tfe.RunCreateOptions{InvokeActionAddrs: []string{"action.x.y"}}, want: []string{"invoke-action-addrs (-invoke)"}},
		{name: "policies", opts: tfe.RunCreateOptions{PolicyPaths: []string{"policies"}}, want: []string{"policy-paths"}},
		{name: "config generation", opts: tfe.RunCreateOptions{AllowConfigGeneration: tfe.Bool(true)}, want: []string{"allow-config-generation (-generate-config-out)"}},
		{name: "run version", opts: tfe.RunCreateOptions{PlanOnly: tfe.Bool(true), TerraformVersion: tfe.String("1.9.0")}, want: []string{"terraform-version"}},
		// An empty apply is carried out (#1076), so it is not an unsupported option.
		{name: "empty apply", opts: tfe.RunCreateOptions{AllowEmptyApply: tfe.Bool(true)}},
		{name: "minimal refresh", opts: tfe.RunCreateOptions{MinimalRefresh: tfe.Bool(true)}, want: []string{"minimal-refresh"}},
		{name: "both false", opts: tfe.RunCreateOptions{AllowEmptyApply: tfe.Bool(false), MinimalRefresh: tfe.Bool(false)}},
		{
			name: "every one is named",
			opts: tfe.RunCreateOptions{TargetAddrs: []string{"a.b"}, Refresh: tfe.Bool(false)},
			want: []string{"target-addrs (-target)", "refresh false (-refresh=false)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, ok, code, detail := decodeRun(t, goTFERunDocument(t, tt.opts))
			if !ok {
				t.Fatalf("the document was refused with %d: %s", code, detail)
			}
			got := unsupportedRunOptionsDetail(&req.Data.Attributes)
			if len(tt.want) == 0 && got != "" {
				t.Fatalf("detail = %q, want the run accepted", got)
			}
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("detail = %q, want it to name %q", got, want)
				}
			}
		})
	}
}
