// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package tracing exports OpenTelemetry traces of the API's requests, with their database statements
// and Redis commands, to the collector the standard OTEL_EXPORTER_OTLP_* variables name. Without one
// it is nil, and nothing is wrapped.
//
// A collector is a system of its own, so a span says what the API did and not for whom: it has route
// templates, operation and table names and error classes, never a path, a query, a statement's text, a
// Redis key or the text of an error.
package tracing

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/michielvha/logger"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/net/http/httpguts"
)

const (
	endpointEnv       = "OTEL_EXPORTER_OTLP_ENDPOINT"
	tracesEndpointEnv = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	protocolEnv       = "OTEL_EXPORTER_OTLP_PROTOCOL"
	tracesProtocolEnv = "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"
	headersEnv        = "OTEL_EXPORTER_OTLP_HEADERS"
	tracesHeadersEnv  = "OTEL_EXPORTER_OTLP_TRACES_HEADERS"
	attributesEnv     = "OTEL_RESOURCE_ATTRIBUTES"
	disabledEnv       = "OTEL_SDK_DISABLED"
	exporterEnv       = "OTEL_TRACES_EXPORTER"

	// failureLogInterval is the least time between two logged export failures. A collector that is
	// down fails every few seconds.
	failureLogInterval = time.Minute
)

// Tracing makes the spans of one API process. Its methods do nothing on a nil receiver.
type Tracing struct {
	provider *sdktrace.TracerProvider
	tracer   trace.Tracer
}

// New returns tracing over provider.
func New(provider *sdktrace.TracerProvider) *Tracing {
	return &Tracing{provider: provider, tracer: provider.Tracer("github.com/michielvha/stackweaver/backend/internal/api/tracing")}
}

// FromEnv returns tracing to the collector the environment names, or nil without one. It does not
// connect. The SDK reads the other standard variables itself: the headers, the sampler, the service
// name and the batch limits.
func FromEnv(ctx context.Context, getenv func(string) string) (*Tracing, error) {
	if strings.EqualFold(strings.TrimSpace(getenv(disabledEnv)), "true") || strings.EqualFold(strings.TrimSpace(getenv(exporterEnv)), "none") {
		return nil, nil //nolint:nilnil // no tracing is an answer, not a failure
	}
	on := false
	for _, name := range []string{endpointEnv, tracesEndpointEnv} {
		value := strings.TrimSpace(getenv(name))
		if value == "" {
			continue
		}
		on = true
		address, err := url.Parse(value)
		// The value may hold a password, so the error does not repeat it.
		if err != nil || address.Scheme != "http" && address.Scheme != "https" || address.Hostname() == "" || address.User != nil {
			return nil, fmt.Errorf("%s must be an http or https address without credentials; put those in OTEL_EXPORTER_OTLP_HEADERS", name)
		}
	}
	if !on {
		return nil, nil //nolint:nilnil // no tracing is an answer, not a failure
	}
	for _, name := range []string{tracesProtocolEnv, protocolEnv} {
		value := strings.TrimSpace(getenv(name))
		if value == "" {
			continue
		}
		if value != "http/protobuf" {
			return nil, fmt.Errorf("%s must be http/protobuf, which collectors receive on port 4318 by default", name)
		}
		break // the one for traces decides over the general one
	}
	for _, name := range []string{headersEnv, tracesHeadersEnv} {
		if !readableHeaders(getenv(name)) {
			return nil, fmt.Errorf("%s must be a list of name=value pairs with commas between them and URL-encoded values", name)
		}
	}
	exporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("setting up the trace exporter: %w", err)
	}
	about, err := resource.New(ctx, resource.WithTelemetrySDK(),
		resource.WithAttributes(attribute.String("service.name", "stackweaver-api")), resource.WithFromEnv())
	if err != nil {
		// The error quotes the value.
		return nil, fmt.Errorf("%s must be a list of name=value pairs with commas between them", attributesEnv)
	}
	var loggedAt atomic.Int64
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		now, last := time.Now().UnixNano(), loggedAt.Load()
		if now-last >= int64(failureLogInterval) && loggedAt.CompareAndSwap(last, now) {
			logger.Warnf("Exporting traces: %v", err)
		}
	}))
	return New(sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter), sdktrace.WithResource(about))), nil
}

// readableHeaders says whether the SDK can read all of value. It writes a pair it cannot read to the log,
// with the credential that may be in it, and sends the traces without that header.
func readableHeaders(value string) bool {
	for pair := range strings.SplitSeq(value, ",") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		name, text, found := strings.Cut(pair, "=")
		if _, err := url.PathUnescape(text); err != nil || !found || !httpguts.ValidHeaderFieldName(strings.TrimSpace(name)) {
			return false
		}
	}
	return true
}

// Shutdown sends the spans that are still waiting, within ctx.
func (t *Tracing) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	if err := t.provider.Shutdown(ctx); err != nil {
		return fmt.Errorf("sending the last traces: %w", err)
	}
	return nil
}

// start starts a span for a call to another system under the request ctx belongs to. Work outside a
// request has no span: it would be a trace of its own for every statement of a background loop.
func (t *Tracing) start(ctx context.Context, name string) (context.Context, trace.Span, bool) {
	if ctx == nil || !trace.SpanFromContext(ctx).IsRecording() {
		return ctx, nil, false
	}
	ctx, span := t.tracer.Start(ctx, name, trace.WithSpanKind(trace.SpanKindClient))
	return ctx, span, true
}

// errorClass is what a span says of a failure. The text can quote a value or an address.
func errorClass(err error) string {
	var state interface{ SQLState() string }
	var network interface {
		error
		Timeout() bool
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &state):
		return state.SQLState()
	case errors.As(err, &network):
		return "connection"
	default:
		return "other"
	}
}

// oneOf returns value when it is in known, and other otherwise.
func oneOf(value string, known []string) string {
	if slices.Contains(known, value) {
		return value
	}
	return "other"
}
