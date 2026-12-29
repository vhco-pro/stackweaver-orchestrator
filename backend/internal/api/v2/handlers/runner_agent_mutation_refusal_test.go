// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The executor reads the reason of a refused admission from a 409 only. A configured identity that
// cannot be used is such a refusal; any other failure to prepare is the server's and says nothing.
func TestMutationPreparationErrors(t *testing.T) {
	h := &RunnerAgentHandler{}
	binding := uuid.New()
	bound := &models.Run{ID: "run-1", Attempt: 1, Placement: models.JobPlacement{IdentityAttempt: 1, Identity: &models.PlacementIdentity{
		BindingID: &binding, Name: "deploy-role", Mechanism: models.IdentityMechanismAWSIRSA,
	}}}
	_, refusal := h.mutationEnvironment(t.Context(), bound, nil)
	for _, tc := range []struct {
		name string
		err  error
		code int
		want string
	}{
		{"identity binding", refusal, http.StatusConflict, "deploy-role"},
		{"database failure", errors.New("connection reset by private-database"), http.StatusInternalServerError, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("the preparation did not fail")
			}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
			h.writeMutationPreparationError(c, bound, tc.err)
			if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.want) || strings.Contains(rec.Body.String(), "private-database") {
				t.Errorf("answer = HTTP %d %s, want %d with %q", rec.Code, rec.Body, tc.code, tc.want)
			}
		})
	}
}
