// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
)

func init() {
	registerErrorCases(errorCase{
		route:   "DELETE /api/v2/runners/:id",
		name:    "launcher-runs-work",
		summary: "The launcher is running work. The same status asks for another attempt when its work is changing.",
		status:  http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			r := infraRunnerWithActiveClaims(t, w)
			return w.jsonRequest(t, http.MethodDelete, "/api/v2/runners/"+r.id, nil)
		},
	})
}
