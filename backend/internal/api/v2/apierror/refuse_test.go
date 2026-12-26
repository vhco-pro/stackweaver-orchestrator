// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type fakeMembers struct {
	org    uuid.UUID
	member bool
	err    error
}

func (f fakeMembers) UserInOrg(context.Context, uuid.UUID, uuid.UUID) (bool, error) {
	return f.member, f.err
}

func (f fakeMembers) OrgOfProject(context.Context, uuid.UUID) (uuid.UUID, error) {
	return f.org, nil
}

// Inside the organization the refusal is a 403 with its reason; to anyone else the object does not exist.
func TestRefuse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	org := uuid.New()
	for name, tc := range map[string]struct {
		members fakeMembers
		wall    uuid.UUID // the organization the org wall let a token into
		want    int
		detail  string
	}{
		"member":                         {fakeMembers{org: org, member: true}, uuid.Nil, http.StatusForbidden, "no access"},
		"outsider":                       {fakeMembers{org: org}, uuid.Nil, http.StatusNotFound, "not found"},
		"token of the organization":      {fakeMembers{org: org}, org, http.StatusForbidden, "no access"},
		"token of another organization":  {fakeMembers{org: org}, uuid.New(), http.StatusNotFound, "not found"},
		"membership that cannot be read": {fakeMembers{org: org, err: errors.New("secret-host is down")}, uuid.Nil, http.StatusInternalServerError, "Failed to check permissions"},
	} {
		for kind, refuse := range map[string]func(*gin.Context){
			"organization": func(c *gin.Context) {
				RefuseInOrganization(c, tc.members, uuid.New(), org, "no access", "not found")
			},
			"project": func(c *gin.Context) {
				RefuseInProject(c, tc.members, uuid.New(), uuid.New(), "no access", "not found")
			},
		} {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
			if tc.wall != uuid.Nil {
				c.Set("resolved_org_id", tc.wall)
			}
			refuse(c)
			if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.detail) || strings.Contains(w.Body.String(), "secret-host") {
				t.Errorf("%s, %s = %d %s, want %d with %q", name, kind, w.Code, w.Body, tc.want, tc.detail)
			}
		}
	}
}
