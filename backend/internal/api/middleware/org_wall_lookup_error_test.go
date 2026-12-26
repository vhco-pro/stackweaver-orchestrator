// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// A client that manages resources drops one from its records on a 404, so only a lookup that found
// nothing may answer 404. Any other failure is a 503, which says nothing about the resource and does
// not repeat the error.
func TestOrgWall_LookupErrorIsNotAbsence(t *testing.T) {
	gin.SetMode(gin.TestMode)
	org := uuid.New()
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"record not found":         {gorm.ErrRecordNotFound, http.StatusNotFound},
		"wrapped record not found": {fmt.Errorf("getting workspace: %w", gorm.ErrRecordNotFound), http.StatusNotFound},
		"text no column can hold":  {&pgconn.PgError{Code: "22021"}, http.StatusNotFound},
		"text that is no uuid":     {&pgconn.PgError{Code: "22P02"}, http.StatusNotFound},
		"database restarting":      {&pgconn.PgError{Code: "57P01", Message: "secret-host"}, http.StatusServiceUnavailable},
		"connection refused":       {errors.New("dial tcp secret-host:5432"), http.StatusServiceUnavailable},
		"timeout":                  {context.DeadlineExceeded, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			identity := func(c *gin.Context) {
				c.Set("token_kind", models.APIKeyKindOrg)
				c.Set("token_org_id", org)
			}
			reached := false
			engine := gin.New()
			engine.GET("/api/v2/workspaces/:id", identity, OrgResolutionWall(&fakeResolver{err: tc.err}), func(*gin.Context) { reached = true })
			engine.GET("/api/v2/varsets/:id", identity, OrgResolutionWall(&fakeResolver{err: tc.err}), func(*gin.Context) { reached = true })
			engine.GET("/body", identity, func(c *gin.Context) {
				reached = AuthorizeBodyResolvedOrg(c, &fakeResolver{}, func(OrgResolver) (uuid.UUID, error) { return uuid.Nil, tc.err }) || reached
			})
			for _, path := range []string{"/api/v2/workspaces/ws-1", "/api/v2/varsets/varset-1", "/body"} {
				w := httptest.NewRecorder()
				engine.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
				if w.Code != tc.want || reached || strings.Contains(w.Body.String(), "secret-host") || !strings.Contains(w.Body.String(), `"errors"`) {
					t.Errorf("%s: %d %s, handler reached %t; want %d as an error document without the cause", path, w.Code, w.Body, reached, tc.want)
				}
			}
		})
	}
}

// The variable set and team routes answer a resource outside the token's organizations as a missing one.
// While memberships cannot be read, nobody knows which of the two an existing resource is, so it has the
// answer of a missing one too.
func TestOrgWall_ConcealedMembershipLookupError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	down := errors.New("connection refused")
	for route, path := range map[string]string{
		"/api/v2/varsets/:id": "/api/v2/varsets/varset-1",
		"/api/v2/teams/:id":   "/api/v2/teams/" + uuid.NewString(),
	} {
		for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
			t.Run(method+" "+route, func(t *testing.T) {
				answer := func(resolver *fakeResolver) string {
					engine := gin.New()
					engine.Handle(method, route, func(c *gin.Context) {
						c.Set("token_kind", models.APIKeyKindUser)
						c.Set("user_id", uuid.New())
					}, OrgResolutionWall(resolver), func(c *gin.Context) { c.Status(http.StatusOK) })
					w := httptest.NewRecorder()
					engine.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, path, http.NoBody))
					return fmt.Sprintf("%d %s", w.Code, w.Body)
				}
				absent := answer(&fakeResolver{err: gorm.ErrRecordNotFound, memberErr: down})
				if !strings.HasPrefix(absent, "404 ") {
					t.Fatalf("an absent resource = %s, want 404", absent)
				}
				for name, resolver := range map[string]*fakeResolver{
					"membership unknown": {org: uuid.New(), memberErr: down},
					"no member":          {org: uuid.New()},
				} {
					if got := answer(resolver); got != absent {
						t.Errorf("%s: an existing resource = %s, an absent one = %s", name, got, absent)
					}
				}
			})
		}
	}
}

// A token whose scope does not allow the method is refused for that, also while the lookup fails.
func TestOrgWall_VarsetScopeBeforeLookupError(t *testing.T) {
	org := uuid.New()
	readOnly := wallTestCase{
		route: "/api/v2/varsets/:id", reqPath: "/api/v2/varsets/varset-1", method: http.MethodPatch, tokenKind: models.APIKeyKindOrg,
		tokenOrgID: &org, apiKey: orgKey(org, "read"), resolver: &fakeResolver{err: errors.New("connection refused")},
	}
	if code := runWall(t, readOnly); code != http.StatusForbidden {
		t.Errorf("read-only token on a write during a failure = %d, want 403", code)
	}
}

// The team routes answer every refusal as a missing team. A policy or owner read that failed refuses
// nothing, so it must not read as a deleted team either.
func TestOrgWall_ConcealedPolicyLookupError(t *testing.T) {
	org, user := uuid.New(), uuid.New()
	down := errors.New("connection refused")
	for name, tc := range map[string]struct {
		resolver *fakeResolver
		want     int
	}{
		"user tokens off": {&fakeResolver{org: org, member: true, userTokensOff: true}, http.StatusNotFound},
		"policy failed":   {&fakeResolver{org: org, member: true, policyErr: down}, http.StatusServiceUnavailable},
		"owner failed":    {&fakeResolver{org: org, member: true, userTokensOff: true, ownerErr: down}, http.StatusServiceUnavailable},
	} {
		code := runWall(t, wallTestCase{route: "/api/v2/teams/:id", reqPath: "/api/v2/teams/" + uuid.NewString(), tokenKind: models.APIKeyKindUser, userID: &user, resolver: tc.resolver})
		if code != tc.want {
			t.Errorf("%s = %d, want %d", name, code, tc.want)
		}
	}
}

// failingConnector is a database that no connection reaches.
type failingConnector struct{}

var errDatabaseDown = errors.New("database is down")

func (failingConnector) Connect(context.Context) (driver.Conn, error) { return nil, errDatabaseDown }
func (failingConnector) Driver() driver.Driver                        { return nil }

// Every lookup of the production resolver passes a database failure on instead of reporting an absent
// record, and one that takes a UUID reports a malformed id as absent without asking the database.
func TestDBOrgResolver_LookupErrors(t *testing.T) {
	conn := sql.OpenDB(failingConnector{})
	t.Cleanup(func() { _ = conn.Close() })
	db, err := dbtest.OpenDialector(t, postgres.New(postgres.Config{Conn: conn}), &gorm.Config{DisableAutomaticPing: true, Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	resolver := reflect.ValueOf(NewDBOrgResolver(db))
	lookup := func(method int, id string) error {
		out := resolver.Method(method).Call([]reflect.Value{reflect.ValueOf(id)})
		err, _ := out[1].Interface().(error)
		return err
	}
	lookups := 0
	for i := range resolver.NumMethod() {
		name := resolver.Type().Method(i).Name
		if !strings.HasPrefix(name, "By") {
			continue
		}
		lookups++
		if err := lookup(i, uuid.NewString()); !errors.Is(err, errDatabaseDown) {
			t.Errorf("%s with the database down = %v, want the database's error", name, err)
		}
		if err := lookup(i, "not-a-uuid"); !errors.Is(err, errDatabaseDown) && !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Errorf("%s of a malformed id = %v, want an absent record or a question to the database", name, err)
		}
	}
	if lookups < 40 {
		t.Fatalf("checked %d lookups, want all of them", lookups)
	}
}
