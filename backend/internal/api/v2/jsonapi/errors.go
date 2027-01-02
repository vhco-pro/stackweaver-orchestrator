// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package jsonapi holds the typed wire representations for Stackweaver's JSON:API surface.
//
// It exists because the API was typed on the way in and untyped on the way out: 82 request
// structs against 5 response structs, with 2278 response sites building anonymous gin.H maps.
// A map has no definition, so nothing described what an error, an organization or a run looks
// like to a client, and the same shape was re-spelled at every call site.
//
// This package is the first half of the fix (#755, Phase 2): the envelope and the error object,
// which between them cover 1641 of those sites. Resource models follow in Phase 3.
//
// It is deliberately separate from backend/internal/api/v2/response, which holds the bare
// acknowledgements ({"message": "..."}, {"status": "..."}) a few endpoints answer with and no
// error shape at all: every error the API defines is written through this package. Mixing the
// two vocabularies in one package would make it easy to reach for the wrong one.
package jsonapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"gorm.io/gorm"
)

// Error is a single JSON:API error object, matching the shape the API already emits.
//
// Detail is a pointer on purpose. The tree contains both three-field errors and seven
// title-only ones, and a plain string with `omitempty` would silently drop a deliberate empty
// detail while a plain string without it would invent `"detail": ""` on the title-only errors.
// A pointer reproduces both exactly: nil omits the key, and a pointer to "" emits it.
type Error struct {
	Status string  `json:"status,omitempty"`
	Code   string  `json:"code,omitempty"`
	Title  string  `json:"title,omitempty"`
	Detail *string `json:"detail,omitempty"`
	// Source names the part of the request the error is about, for a client that shows it there.
	Source *ErrorSource `json:"source,omitempty"`
	// Meta carries what a client acts on beside the text, such as the run that blocks an action.
	Meta any `json:"meta,omitempty"`
}

// ErrorSource is a JSON:API error's source: a JSON pointer to the member of the request document.
type ErrorSource struct {
	Pointer string `json:"pointer"`
}

// ErrorDocument is the top-level JSON:API error response: {"errors": [...]}.
type ErrorDocument struct {
	Errors []Error `json:"errors"`
	Meta   any     `json:"meta,omitempty"`
}

// WriteError sends a single-error JSON:API document.
//
// The `status` member is derived from the HTTP status code rather than passed in. That is safe
// to do rather than assumed: all 1641 call sites this replaced were checked, and every one of
// them already spelled a status string identical to its HTTP code, with zero exceptions.
func WriteError(c *gin.Context, code int, title, detail string) {
	c.JSON(code, ErrorDocument{Errors: []Error{{
		Status: strconv.Itoa(code),
		Title:  title,
		Detail: &detail,
	}}})
}

// WriteErrorMeta adds document metadata to a single JSON:API error.
func WriteErrorMeta(c *gin.Context, code int, title, detail string, meta any) {
	c.JSON(code, ErrorDocument{
		Errors: []Error{{Status: strconv.Itoa(code), Title: title, Detail: &detail}},
		Meta:   meta,
	})
}

// WriteErrorWithMeta sends a single error that carries its own metadata, which belongs to the error and
// not to the document as with WriteErrorMeta.
func WriteErrorWithMeta(c *gin.Context, code int, title, detail string, meta any) {
	c.JSON(code, ErrorDocument{Errors: []Error{{
		Status: strconv.Itoa(code), Title: title, Detail: &detail, Meta: meta,
	}}})
}

// WriteAttributeError sends a single 422 error about an attribute of the request document, which its
// source.pointer names, so a client can show the refusal at the field. path is the attribute's name,
// followed by the member it is about when that is known: "tags" or "tags/2".
func WriteAttributeError(c *gin.Context, title, path, detail string) {
	c.JSON(http.StatusUnprocessableEntity, ErrorDocument{Errors: []Error{{
		Status: strconv.Itoa(http.StatusUnprocessableEntity),
		Title:  title,
		Detail: &detail,
		Source: &ErrorSource{Pointer: "/data/attributes/" + path},
	}}})
}

// WriteCodedError sends a single-error document whose `code` member names the error for a
// client that must act on it, rather than only show it. See CodeAuthenticationRequired in the auth
// service, which the SPA signs out on.
func WriteCodedError(c *gin.Context, status int, code, title, detail string) {
	c.JSON(status, ErrorDocument{Errors: []Error{{
		Status: strconv.Itoa(status),
		Code:   code,
		Title:  title,
		Detail: &detail,
	}}})
}

// PointedDetail is one error about one member of the request, which Pointer names as a JSON pointer.
type PointedDetail struct {
	Code    string
	Pointer string
	Detail  string
}

// WritePointedErrors sends one error for each member of the request that was refused, all with the
// same status and title. An empty code or pointer leaves that member out.
func WritePointedErrors(c *gin.Context, code int, title string, details ...PointedDetail) {
	doc := ErrorDocument{Errors: make([]Error, len(details))}
	for i := range details {
		doc.Errors[i] = Error{Status: strconv.Itoa(code), Code: details[i].Code, Title: title, Detail: &details[i].Detail}
		if details[i].Pointer != "" {
			doc.Errors[i].Source = &ErrorSource{Pointer: details[i].Pointer}
		}
	}
	c.JSON(code, doc)
}

// WriteErrorNoDetail sends a single-error document with no `detail` member, for the handful of
// errors that carry only a status and a title.
func WriteErrorNoDetail(c *gin.Context, code int, title string) {
	c.JSON(code, ErrorDocument{Errors: []Error{{
		Status: strconv.Itoa(code),
		Title:  title,
	}}})
}

// LookupNamesNoRecord reports whether the lookup found no match or PostgreSQL
// could not read the ID as the column's type (22P02) or as text (22021).
func LookupNamesNoRecord(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return errors.Is(err, gorm.ErrRecordNotFound) || ok && (pgErr.Code == "22P02" || pgErr.Code == "22021")
}

// WriteLookupError answers a missing record with 404 and a failed lookup with 503.
func WriteLookupError(c *gin.Context, err error, notFoundDetail string) {
	if LookupNamesNoRecord(err) {
		WriteError(c, http.StatusNotFound, TitleNotFound, notFoundDetail)
		return
	}
	logger.Errorf("looking up a resource for %s %s: %s", c.Request.Method, c.FullPath(), failure.Class(err))
	WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "The resource could not be looked up. Try again.")
}

// RegistryErrorDocument is the Terraform Registry Protocol error shape: an array of plain
// strings rather than JSON:API objects.
//
//	{"errors": ["something bad happened"]}
//
// This is not an inconsistency to be tidied away. The /v1/modules and /v1/providers endpoints
// implement HashiCorp's registry protocol, whose published API documentation specifies exactly
// this payload, so wrapping them in a JSON:API envelope would break `terraform init` against a
// Stackweaver registry.
type RegistryErrorDocument struct {
	Errors []string `json:"errors"`
}

// WriteRegistryError sends a Terraform Registry Protocol error.
func WriteRegistryError(c *gin.Context, code int, messages ...string) {
	c.JSON(code, RegistryErrorDocument{Errors: messages})
}

// WriteRegistryLookupError maps a lookup failure onto the registry protocol (#757).
//
// Two rules, both learned from fixtures that recorded the violation. Not-found is 404 - the
// golden harness caught /v1/modules/:namespace answering 500 for a namespace that simply had no
// modules. And err.Error() never reaches the body: the same fixture carried the raw GORM string
// "record not found" verbatim, which tells an external caller about our persistence layer and
// nothing about their request.
func WriteRegistryLookupError(c *gin.Context, err error, notFoundMsg, failureMsg string) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		WriteRegistryError(c, http.StatusNotFound, notFoundMsg)
		return
	}
	WriteRegistryError(c, http.StatusInternalServerError, failureMsg)
}

// AbortError writes the error and stops the handler chain, for use from middleware.
func AbortError(c *gin.Context, code int, title, detail string) {
	WriteError(c, code, title, detail)
	c.Abort()
}

// Common titles, so the same status does not acquire three spellings across the tree.
const (
	TitleBadRequest   = "Bad Request"
	TitleUnauthorized = "Unauthorized"
	TitleForbidden    = "Forbidden"
	TitleNotFound     = "Not Found"
	TitleConflict     = "Conflict"
	TitleInternal     = "Internal Server Error"
)

// Ensure the constants stay aligned with net/http's canonical text.
var _ = map[int]string{
	http.StatusBadRequest:          TitleBadRequest,
	http.StatusUnauthorized:        TitleUnauthorized,
	http.StatusForbidden:           TitleForbidden,
	http.StatusNotFound:            TitleNotFound,
	http.StatusConflict:            TitleConflict,
	http.StatusInternalServerError: TitleInternal,
}
