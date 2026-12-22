// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package failure

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestClass_NamesTheKindAndNeverTheText(t *testing.T) {
	const leaked = "https://elsewhere.example/?token=the-token"
	var number int
	for want, err := range map[string]error{
		"no error":                nil,
		"timed out":               &url.Error{Op: "Get", URL: leaked, Err: context.DeadlineExceeded},
		"canceled":                fmt.Errorf("%s: %w", leaked, context.Canceled),
		"connection refused":      &url.Error{Op: "Get", URL: leaked, Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}},
		"connection lost":         fmt.Errorf("%s: %w", leaked, syscall.ECONNRESET),
		"answer cut short":        fmt.Errorf("%s: %w", leaked, io.ErrUnexpectedEOF),
		"certificate not trusted": &url.Error{Op: "Get", URL: leaked, Err: &tls.CertificateVerificationError{Err: errors.New(leaked)}},
		"host name not resolved":  &url.Error{Op: "Get", URL: leaked, Err: &net.DNSError{Name: leaked}},
		"content not readable":    json.Unmarshal([]byte(`"the-token"`), &number),
		"request failed":          &url.Error{Op: "Get", URL: leaked, Err: errors.New("failed to parse Location header " + leaked)},
		"unclassified error":      errors.New(leaked),
		"database error 23505":    fmt.Errorf("%s: %w", leaked, &pgconn.PgError{Code: "23505", Message: leaked}),
		"database error":          &pgconn.PgError{Code: leaked},
	} {
		if got := Class(err); got != want {
			t.Errorf("Class(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestReasons_KeepTheirWordsAndTheCause(t *testing.T) {
	cause := errors.New("the-token")
	err := fmt.Errorf("the-token: %w", Wrap("reading the answer", Wrap("decoding", cause)))
	if got, want := Class(err), "reading the answer: decoding: unclassified error"; got != want {
		t.Errorf("Class = %q, want %q", got, want)
	}
	if !errors.Is(err, cause) {
		t.Error("the cause is lost")
	}
	if got := Status("Zitadel answered", 502).Error(); got != "Zitadel answered 502" {
		t.Errorf("Status = %q", got)
	}
	if strings.Contains(Wrap("reading the answer", cause).Error(), "the-token") {
		t.Error("the error repeats its cause's text")
	}
}

func TestPanic_NamesTheKindAndNeverTheText(t *testing.T) {
	recovered := func(fn func()) (value any) {
		defer func() { value = recover() }()
		fn()
		return nil
	}
	none, at := []int{}, 0
	var unset *int
	for want, value := range map[string]any{
		"runtime error: index out of range [0] with length 0": recovered(func() { _ = none[at] }),
		"a string": "the-token",
		"runtime error: invalid memory address or nil pointer dereference": recovered(func() { _ = *unset }),
		"a *errors.errorString": errors.New("the-token"),
		"a failure.posing":      posing{},
		"a *failure.reason":     Wrap("reading the answer", posing{}),
	} {
		if got := Panic(value); got != want {
			t.Errorf("Panic(%v) = %q, want %q", value, got, want)
		}
	}
}

// posing says it is a runtime error, as any type can, and fails when it is asked for its text.
type posing struct{}

func (posing) RuntimeError() {}
func (posing) Error() string { panic("the-token") }

func TestID_LeavesOutWhatIsNotOne(t *testing.T) {
	for value, want := range map[string]string{
		"312478905123456789":                   "312478905123456789",
		"b1f4c1de-6a0c-4f0e-9d53-3c3f0c6f2a11": "b1f4c1de-6a0c-4f0e-9d53-3c3f0c6f2a11",
		"":                                     "(not an ID)",
		"one\nforged line":                     "(not an ID)",
		"https://elsewhere.example/path":       "(not an ID)",
		strings.Repeat("7", 65):                "(not an ID)",
	} {
		if got := ID(value); got != want {
			t.Errorf("ID(%q) = %q, want %q", value, got, want)
		}
	}
}
