// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type failingBody struct{ err error }

func (b failingBody) Read([]byte) (int, error) { return 0, b.err }

func TestReadCompletion_TakesOneWholeReport(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const valid = `{"runner_id":"runner-1","status":"completed"}`
	for name, tc := range map[string]struct {
		body   io.Reader
		status int
		code   string
	}{
		"one report":           {strings.NewReader(valid + "\n"), http.StatusOK, ""},
		"another value after":  {strings.NewReader(valid + `{}`), http.StatusBadRequest, ""},
		"excess after the end": {strings.NewReader(valid + strings.Repeat(" ", 200)), http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge},
		"an incomplete body":   {io.MultiReader(strings.NewReader(valid), failingBody{io.ErrUnexpectedEOF}), http.StatusBadRequest, ""},
		"a body that stalls":   {io.MultiReader(strings.NewReader(valid), failingBody{os.ErrDeadlineExceeded}), http.StatusServiceUnavailable, runnercontract.ErrorCodeReportTooSlow},
		"no status":            {strings.NewReader(`{"runner_id":"runner-1"}`), http.StatusBadRequest, ""},
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/complete", tc.body)
			c.Request.Body = http.MaxBytesReader(rec, c.Request.Body, 100)
			var req JobCompleteRequest
			read := readCompletion(c, &req)
			code, _ := runnercontract.DecodeError(rec.Body.Bytes())
			if read != (tc.status == http.StatusOK) || rec.Code != tc.status || code != tc.code {
				t.Errorf("read = %v, status = %d %q, want %d %q", read, rec.Code, code, tc.status, tc.code)
			}
		})
	}
}
