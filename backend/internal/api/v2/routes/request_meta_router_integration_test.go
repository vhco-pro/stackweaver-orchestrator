// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestRequestMetaThroughRouter proves AC-13 through the full router with verified credentials: a ported
// route called with a user token and the cache drop route called with a launcher's token store the
// route pattern, the client IP Gin derives under each trusted-proxy setting, the user agent and the
// verified token's ID, and neither the request's canaries nor the launcher's reason reach any column.
func TestRequestMetaThroughRouter(t *testing.T) {
	f := newWriterFixture(t)
	sfx := uuid.NewString()[:8]
	canary := "sw-canary-" + uuid.NewString()
	withCanaries := func(req *http.Request) {
		req.URL.RawQuery = "q=" + canary
		req.AddCookie(&http.Cookie{Name: "c", Value: canary})
		req.Header.Set("X-Other", canary)
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("User-Agent", "router-meta/1.0")
		req.RemoteAddr = "10.0.0.5:4444"
	}
	serve := func(t *testing.T, trusted []string, req *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		if err := f.router.SetTrustedProxies(trusted); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.router.SetTrustedProxies(nil) })
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		return w
	}
	// wholeRow is every column of the matching events as JSON, for the canary checks.
	wholeRow := func(t *testing.T, where string, args ...any) string {
		t.Helper()
		var rows []string
		if err := f.db.Raw(`SELECT to_jsonb(a)::text FROM public.audit_logs a WHERE `+where, args...).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		return strings.Join(rows, "\n")
	}

	orgName := "meta-" + sfx
	if w := f.send(t, http.MethodPost, "/api/v2/organizations", `{"data":{"type":"organizations","attributes":{"name":"`+orgName+`","email":"m@test.local"}}}`); w.Code != http.StatusCreated {
		t.Fatalf("create organization: %d %s", w.Code, w.Body.String())
	}
	var org models.Organization
	if err := f.db.Where("name = ?", orgName).First(&org).Error; err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		label   string
		trusted []string
		ip      string
	}{
		{"a ported route behind a trusted proxy", []string{"10.0.0.0/8"}, "203.0.113.9"},
		{"a ported route behind an untrusted proxy", nil, "10.0.0.5"},
	} {
		t.Run(c.label, func(t *testing.T) {
			desc := "d-" + uuid.NewString()[:8]
			req := httptest.NewRequest(http.MethodPatch, "/api/v2/organizations/"+orgName, bytes.NewReader([]byte(`{"data":{"type":"organizations","attributes":{"description":"`+desc+`"}}}`)))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			req.Header.Set("Authorization", "Bearer "+f.token)
			withCanaries(req)
			if w := serve(t, c.trusted, req); w.Code != http.StatusOK {
				t.Fatalf("update: %d %s", w.Code, w.Body.String())
			}
			evs := f.events(t, "organization_id = ? AND action = 'update' AND details->>'description' = ?", org.ID, desc)
			if len(evs) != 1 {
				t.Fatalf("%d update events", len(evs))
			}
			ev := evs[0]
			if str(ev.Route) != "/api/v2/organizations/:name" || str(ev.IP) != c.ip || str(ev.UA) != "router-meta/1.0" || str(ev.TokenID) != f.keyID.String() {
				t.Fatalf("route %s, ip %s, user agent %s, token %s; want the pattern, %s, router-meta/1.0 and %s", str(ev.Route), str(ev.IP), str(ev.UA), str(ev.TokenID), c.ip, f.keyID)
			}
			if row := wholeRow(t, "organization_id = ? AND action = 'update' AND details->>'description' = ?", org.ID, desc); strings.Contains(row, canary) || strings.Contains(row, f.token) {
				t.Fatalf("a request canary or the bearer token reached the stored event: %s", row)
			}
		})
	}

	// The launcher: a pool, a runner on it and the runner's verified token, as registration leaves them.
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "meta-pool-" + sfx}
	runner := &models.Runner{ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "meta-runner-" + sfx, Status: models.RunnerStatusOnline, MaxConcurrentJobs: 1}
	for _, obj := range []any{pool, runner} {
		if err := f.db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	key, runnerToken, err := f.keys.CreateRunnerToken(f.user.ID, runner.ID, org.ID, pool.ID, "meta-runner-token")
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		label   string
		trusted []string
		ip      string
	}{
		{"the cache drop behind a trusted proxy", []string{"10.0.0.0/8"}, "203.0.113.9"},
		{"the cache drop behind an untrusted proxy", nil, "10.0.0.5"},
	} {
		t.Run(c.label, func(t *testing.T) {
			p := &models.CachePromotion{
				OrganizationID: org.ID, AgentPoolID: &pool.ID, RunnerID: runner.ID, JobKind: string(models.JobTypeTofuRun), JobID: "run-meta-" + uuid.NewString()[:8],
				Entry: models.JSONB{"kind": "provider", "name": "registry.opentofu.org/hashicorp/null", "version": "3.2.4", "platform": "linux_amd64"}, Status: models.CachePromotionPending,
			}
			if err := f.db.Create(p).Error; err != nil {
				t.Fatal(err)
			}
			body, _ := json.Marshal(map[string]any{"reason": "the digest differs; credential " + canary, "poisoned": true})
			req := httptest.NewRequest(http.MethodPost, "/api/v2/runner/cache/promotions/"+p.ID.String()+"/drop", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+runnerToken)
			withCanaries(req)
			if w := serve(t, c.trusted, req); w.Code != http.StatusOK {
				t.Fatalf("drop: %d %s", w.Code, w.Body.String())
			}
			where := "action = 'cache.poisoning_refused' AND details->>'job_id' = ?"
			evs := f.events(t, where, p.JobID)
			if len(evs) != 1 {
				t.Fatalf("%d refusal events", len(evs))
			}
			ev := evs[0]
			if str(ev.Route) != "/api/v2/runner/cache/promotions/:id/drop" || str(ev.IP) != c.ip || str(ev.UA) != "router-meta/1.0" || str(ev.TokenID) != key.ID.String() {
				t.Fatalf("route %s, ip %s, user agent %s, token %s; want the pattern, %s, router-meta/1.0 and the launcher token %s", str(ev.Route), str(ev.IP), str(ev.UA), str(ev.TokenID), c.ip, key.ID)
			}
			if row := wholeRow(t, where, p.JobID); strings.Contains(row, canary) || strings.Contains(row, runnerToken) || strings.Contains(row, "the digest differs") {
				t.Fatalf("the launcher's reason, a request canary or its token reached the stored refusal: %s", row)
			}
		})
	}
}
