// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestReportLimit(t *testing.T) {
	const most = 256 << 20
	for memory, want := range map[int64]int64{0: most, 64 << 20: LargeReportBytes, 512 << 20: 16 << 20, 1 << 30: 32 << 20, 64 << 30: most} {
		if got := ReportLimit(memory, most); got != want {
			t.Errorf("ReportLimit(%d) = %d, want %d", memory, got, want)
		}
	}
}

// unread fails the test when a refused report's body is read.
type unread struct{ t *testing.T }

func (b unread) Read([]byte) (int, error) {
	b.t.Error("the body of a refused report was read")
	return 0, io.EOF
}

// reports serves /complete as a job of the organization the request names, or as a launcher when it
// names none.
func reports(large, handle gin.HandlerFunc) http.Handler {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/complete", func(c *gin.Context) {
		if name := c.GetHeader("Organization"); name != "" {
			organization := uuid.NewSHA1(uuid.Nil, []byte(name))
			c.Set("api_key", &models.APIKey{OrganizationID: &organization})
			c.Set(JobPrincipalKey, apikey.JobPrincipal{JobID: "run-1"})
		}
	}, large, handle)
	return r
}

func report(t *testing.T, r http.Handler, body io.Reader, size int64) *httptest.ResponseRecorder {
	return reportOf(t, r, body, size, "acme", true)
}

func reportOf(t *testing.T, r http.Handler, body io.Reader, size int64, organization string, plan bool) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/complete", body)
	req.ContentLength = size
	req.Header.Set("Organization", organization)
	if plan {
		req.Header.Set(runnercontract.PlanReportHeader, "1")
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestLargeReports_RefusesBeforeItReads(t *testing.T) {
	r := reports(LargeReports(512<<20, 256<<20), func(c *gin.Context) {
		if _, err := io.Copy(io.Discard, c.Request.Body); err != nil {
			c.Status(http.StatusTeapot)
			return
		}
		c.Status(http.StatusOK)
	})
	rec := report(t, r, unread{t}, 33<<20)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	code, detail := runnercontract.DecodeError(rec.Body.Bytes())
	if code != runnercontract.ErrorCodeRequestBodyTooLarge {
		t.Errorf("code = %q", code)
	}
	for _, want := range []string{"33.0 MiB", "accepts 16.0 MiB", "memory limit is 512 MiB", "at least 1056 MiB"} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail %q does not name %q", detail, want)
		}
	}
	zeros := func(n int64) io.Reader { return strings.NewReader(strings.Repeat("0", int(n))) }
	if rec := report(t, r, zeros(16<<20), 16<<20); rec.Code != http.StatusOK {
		t.Errorf("a report at the limit = %d", rec.Code)
	}
	if rec := report(t, r, zeros(16<<20+1), -1); rec.Code != http.StatusTeapot {
		t.Errorf("a longer report of unknown size = %d, want its read to fail", rec.Code)
	}
}

func TestLargeReports_TakesOneAtATime(t *testing.T) {
	inside, leave := make(chan struct{}, 2), make(chan struct{})
	r := reports(largeReports(0, 256<<20, reportTimes{wait: 50 * time.Millisecond, stall: time.Minute, body: time.Minute}), func(c *gin.Context) {
		if c.Request.ContentLength >= LargeReportBytes {
			inside <- struct{}{}
			<-leave
		}
		c.Status(http.StatusOK)
	})
	first := make(chan int)
	go func() { first <- report(t, r, strings.NewReader(""), LargeReportBytes).Code }()
	<-inside
	busy := report(t, r, unread{t}, LargeReportBytes)
	code, _ := runnercontract.DecodeError(busy.Body.Bytes())
	if busy.Code != http.StatusServiceUnavailable || busy.Header().Get("Retry-After") == "" || code != runnercontract.ErrorCodeReportBusy {
		t.Errorf("a second large report = %d %q", busy.Code, code)
	}
	if rec := report(t, r, strings.NewReader("{}"), 2); rec.Code != http.StatusOK {
		t.Errorf("a small report beside a large one = %d", rec.Code)
	}
	close(leave)
	if got := <-first; got != http.StatusOK {
		t.Errorf("the first report = %d", got)
	}
	if rec := report(t, r, strings.NewReader(""), LargeReportBytes); rec.Code != http.StatusOK {
		t.Errorf("a large report after the first = %d", rec.Code)
	}
}

// Only a plan takes many times its report while it is stored. Any other report keeps the route's limit.
func TestLargeReports_LimitsOnlyPlansByMemory(t *testing.T) {
	r := reports(LargeReports(128<<20, 256<<20), func(c *gin.Context) { c.Status(http.StatusOK) })
	if rec := reportOf(t, r, strings.NewReader(""), 33<<20, "acme", false); rec.Code != http.StatusOK {
		t.Errorf("an inventory of 33 MiB = %d", rec.Code)
	}
	if rec := reportOf(t, r, unread{t}, 33<<20, "acme", true); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a plan of 33 MiB = %d, want 413", rec.Code)
	}
}

// A launcher reports failed starts with its own key. Those are small and never wait.
func TestLargeReports_KeepsLaunchersOutOfThePlace(t *testing.T) {
	r := reports(LargeReports(0, 256<<20), func(c *gin.Context) {
		if _, err := io.Copy(io.Discard, c.Request.Body); err != nil {
			c.Status(http.StatusTeapot)
			return
		}
		c.Status(http.StatusOK)
	})
	if rec := reportOf(t, r, unread{t}, LargeReportBytes+1, "", false); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a large report with a launcher key = %d, want 413", rec.Code)
	}
	if rec := reportOf(t, r, strings.NewReader(strings.Repeat("0", LargeReportBytes+1)), -1, "", false); rec.Code != http.StatusTeapot {
		t.Errorf("one of unknown size = %d, want its read to fail", rec.Code)
	}
}

// An organization that sends one large report after another lets the others in between.
func TestLargeReports_TakesOrganizationsInTurn(t *testing.T) {
	inside, leave := make(chan string), make(chan struct{})
	r := reports(largeReports(0, 256<<20, reportTimes{wait: 50 * time.Millisecond, stall: time.Minute, body: time.Minute}), func(c *gin.Context) {
		inside <- c.GetHeader("Organization")
		<-leave
		c.Status(http.StatusOK)
	})
	send := func(organization string) chan int {
		code := make(chan int, 1)
		go func() {
			code <- reportOf(t, r, strings.NewReader(""), LargeReportBytes, organization, false).Code
		}()
		return code
	}
	first := send("busy")
	<-inside
	if code := <-send("other"); code != http.StatusServiceUnavailable {
		t.Fatalf("a report beside another = %d, want 503", code)
	}
	leave <- struct{}{}
	<-first
	again := send("busy")
	select {
	case <-inside:
		t.Fatal("the organization that was served last went before the one that was sent away")
	case code := <-again:
		if code != http.StatusServiceUnavailable {
			t.Fatalf("the busy organization = %d, want 503", code)
		}
	}
	other := send("other")
	if got := <-inside; got != "other" {
		t.Fatalf("served %q", got)
	}
	leave <- struct{}{}
	<-other
	again = send("busy")
	if got := <-inside; got != "busy" {
		t.Fatalf("served %q", got)
	}
	leave <- struct{}{}
	<-again
}

// A sender that stops in the middle of its report gives the place back.
func TestLargeReports_DropsASenderThatStalls(t *testing.T) {
	read := make(chan error, 1)
	server := httptest.NewServer(reports(largeReports(0, 256<<20, reportTimes{wait: 50 * time.Millisecond, stall: 100 * time.Millisecond, body: time.Minute}), func(c *gin.Context) {
		_, err := io.Copy(io.Discard, c.Request.Body)
		read <- err
		if err == nil {
			// The body's deadline is gone once the body has arrived.
			time.Sleep(200 * time.Millisecond)
			err = c.Request.Context().Err()
		}
		if err != nil {
			c.Status(http.StatusTeapot)
			return
		}
		c.Status(http.StatusOK)
	}))
	defer server.Close()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := fmt.Fprintf(conn, "POST /complete HTTP/1.1\r\nHost: api\r\nOrganization: slow\r\nContent-Length: %d\r\n\r\n{", LargeReportBytes); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err == nil {
			t.Error("a body that never arrived was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled sender still holds the place")
	}
	if answer, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Errorf("the stalled sender got no answer: %v", err)
	} else {
		_ = answer.Body.Close()
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/complete", strings.NewReader(strings.Repeat("0", LargeReportBytes)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Organization", "next")
	answer, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		t.Errorf("the next report = %d", answer.StatusCode)
	}
}
