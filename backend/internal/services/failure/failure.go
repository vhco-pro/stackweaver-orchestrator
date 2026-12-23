// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package failure names why a call failed in fixed words, for a log or an answer that must not
// repeat what the other side wrote. The text of an error from an HTTP client, a decoder or an
// identity provider can hold an address, a header or a value, and any of those can be a credential.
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
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
)

// sqlState is the form of a PostgreSQL error code; anything else in that field is the server's text.
var sqlState = regexp.MustCompile(`^[0-9A-Z]{5}$`)

// reason is an error in this code's own words. Its text is safe to log; Unwrap gives the cause.
type reason struct {
	text  string
	cause error
}

func (r *reason) Error() string {
	if r.cause == nil {
		return r.text
	}
	return r.text + ": " + Class(r.cause)
}

func (r *reason) Unwrap() error { return r.cause }

// New returns an error that says text, which must be a constant.
func New(text string) error { return &reason{text: text} }

// Status returns an error that says text, which must be a constant, and a number: the HTTP status
// answered, or a count.
func Status(text string, status int) error {
	return &reason{text: text + " " + strconv.Itoa(status)}
}

// Wrap returns an error that says text, which must be a constant, and the class of cause.
func Wrap(text string, cause error) error { return &reason{text: text, cause: cause} }

// Class says why err happened: in this code's own words when New, Status or Wrap made it, and as
// one of a fixed set of categories otherwise. It never repeats another error's text.
func Class(err error) string {
	if err == nil {
		return "no error"
	}
	if own, ok := errors.AsType[*reason](err); ok {
		return own.Error()
	}
	if database, ok := errors.AsType[*pgconn.PgError](err); ok {
		if !sqlState.MatchString(database.Code) {
			return "database error"
		}
		return "database error " + database.Code
	}
	if network, ok := errors.AsType[net.Error](err); ok && network.Timeout() {
		return "timed out"
	}
	is := func(targets ...error) bool {
		for _, target := range targets {
			if errors.Is(err, target) {
				return true
			}
		}
		return false
	}
	switch {
	case is(context.DeadlineExceeded):
		return "timed out"
	case is(context.Canceled):
		return "canceled"
	case is(gorm.ErrRecordNotFound):
		return "record not found"
	case is(syscall.ECONNREFUSED):
		return "connection refused"
	case is(syscall.ECONNRESET, syscall.EPIPE):
		return "connection lost"
	case is(io.EOF, io.ErrUnexpectedEOF):
		return "answer cut short"
	case as[*tls.CertificateVerificationError](err):
		return "certificate not trusted"
	case as[*net.DNSError](err):
		return "host name not resolved"
	case as[*json.SyntaxError](err), as[*json.UnmarshalTypeError](err):
		return "content not readable"
	case as[*url.Error](err), as[net.Error](err):
		return "request failed"
	default:
		return "unclassified error"
	}
}

func as[T error](err error) bool {
	_, ok := errors.AsType[T](err)
	return ok
}

// Panic says what a recovered panic was: the Go runtime's own message for an error of its own, such
// as an index out of range, and the type alone of anything else, since its text can hold what a
// caller sent. Only the runtime's own types are asked for their text: any type can call itself a
// runtime.Error. The stack says where it was.
func Panic(recovered any) string {
	if err, ok := recovered.(runtime.Error); ok {
		from := reflect.TypeOf(recovered)
		if from.Kind() == reflect.Pointer {
			from = from.Elem()
		}
		if from.PkgPath() == "runtime" {
			return err.Error()
		}
	}
	return fmt.Sprintf("a %T", recovered)
}

// identifier is the form of the IDs an identity provider gives its users and sessions.
var identifier = regexp.MustCompile(`^[0-9A-Za-z_-]{1,64}$`)

// ID returns value when it has the form of an ID, for a log that names what another system sent.
func ID(value string) string {
	if !identifier.MatchString(value) {
		return "(not an ID)"
	}
	return value
}
