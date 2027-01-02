// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tracing

import (
	"net/http"
	"slices"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Requests gives every request next answers a trace, except those for a path of skip. Like the
// metrics it goes around the router.
func (t *Tracing) Requests(next http.Handler, skip ...string) http.Handler {
	if t == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains(skip, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		method := metrics.Method(r)
		options := []trace.SpanStartOption{trace.WithSpanKind(trace.SpanKindServer), trace.WithNewRoot()}
		// Anyone can send a traceparent, so it does not decide the ID or the sampling of a trace here.
		// The text that may come with it, the tracestate, stays out.
		if remote := trace.SpanContextFromContext(propagation.TraceContext{}.Extract(r.Context(), propagation.HeaderCarrier(r.Header))); remote.IsValid() {
			options = append(options, trace.WithLinks(trace.Link{SpanContext: remote.WithTraceState(trace.TraceState{})}))
		}
		ctx, span := t.tracer.Start(r.Context(), method, options...)
		answer := metrics.Watch(w, r)
		traced := r.WithContext(ctx)
		// Deferred, because an answer that is broken off leaves the handler in a panic.
		defer func() {
			// The server removes an upload's temporary files through the request it made.
			r.MultipartForm = traced.MultipartForm
			route, status := answer.Route(), answer.Status()
			span.SetName(method + " " + route)
			span.SetAttributes(attribute.String("http.request.method", method), attribute.String("http.route", route),
				attribute.Int("http.response.status_code", status))
			if status >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, "")
			}
			span.End()
		}()
		next.ServeHTTP(answer, traced)
		answer.Returned()
	})
}
