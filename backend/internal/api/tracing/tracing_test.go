// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tracing_test

import (
	"bytes"
	"context"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/tracing"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func recorder(t *testing.T) (*tracing.Tracing, *tracetest.SpanRecorder) {
	t.Helper()
	spans := tracetest.NewSpanRecorder()
	return tracing.New(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))), spans
}

func attributes(span sdktrace.ReadOnlySpan) map[string]string {
	got := map[string]string{}
	for _, a := range span.Attributes() {
		got[string(a.Key)] = a.Value.String()
	}
	return got
}

// everything is all the text a span sends to the collector.
func everything(span sdktrace.ReadOnlySpan) string {
	var b strings.Builder
	b.WriteString(span.Name() + " " + span.Status().Description)
	attrs := slices.Clone(span.Attributes())
	for _, e := range span.Events() {
		b.WriteString(" " + e.Name)
		attrs = append(attrs, e.Attributes...)
	}
	for _, l := range span.Links() {
		b.WriteString(" " + l.SpanContext.TraceState().String())
		attrs = append(attrs, l.Attributes...)
	}
	attrs = append(attrs, span.Resource().Attributes()...)
	for _, a := range attrs {
		b.WriteString(" " + string(a.Key) + "=" + a.Value.String())
	}
	return b.String()
}

func TestFromEnv(t *testing.T) {
	const endpoint, traces, protocol = "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_PROTOCOL"
	const tracesProtocol, headers, tracesHeaders = "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_HEADERS"
	const attributes, exporter = "OTEL_RESOURCE_ATTRIBUTES", "OTEL_TRACES_EXPORTER"
	for _, tc := range []struct {
		name    string
		env     map[string]string
		on      bool
		wantErr string
	}{
		{name: "nothing set"},
		{name: "empty", env: map[string]string{endpoint: " "}},
		{name: "endpoint", env: map[string]string{endpoint: "http://collector:4318"}, on: true},
		{name: "traces endpoint", env: map[string]string{traces: "https://collector/v1/traces"}, on: true},
		{name: "disabled", env: map[string]string{endpoint: "http://collector:4318", "OTEL_SDK_DISABLED": "true"}},
		{name: "disabled with an address it refuses", env: map[string]string{endpoint: "collector:4318", protocol: "grpc", "OTEL_SDK_DISABLED": "true"}},
		{name: "no scheme", env: map[string]string{endpoint: "collector:4318"}, wantErr: endpoint},
		{name: "password in the address", env: map[string]string{traces: (&url.URL{Scheme: "http", User: url.UserPassword("user", "hunter2"), Host: "collector"}).String()}, wantErr: traces},
		{name: "gRPC", env: map[string]string{endpoint: "http://collector:4317", protocol: "grpc"}, wantErr: protocol},
		{name: "gRPC for traces", env: map[string]string{endpoint: "http://collector:4317", protocol: "http/protobuf", tracesProtocol: "grpc"}, wantErr: tracesProtocol},
		{name: "gRPC for the other signals", env: map[string]string{endpoint: "http://collector:4318", protocol: "grpc", tracesProtocol: "http/protobuf"}, on: true},
		{name: "no exporter", env: map[string]string{endpoint: "http://collector:4318", exporter: "none"}},
		{name: "headers", env: map[string]string{endpoint: "http://collector:4318", headers: "Authorization=Bearer%20hunter2, x-tenant = a,", tracesHeaders: "x=a=b"}, on: true},
		// The SDK writes what it cannot read of these to the log and sends the traces without it.
		{name: "header with a colon", env: map[string]string{endpoint: "http://collector:4318", headers: "Authorization: Bearer hunter2"}, wantErr: headers},
		{name: "header with a wrong escape", env: map[string]string{endpoint: "http://collector:4318", tracesHeaders: "Authorization=%zzhunter2"}, wantErr: tracesHeaders},
		{name: "header with a wrong name", env: map[string]string{endpoint: "http://collector:4318", headers: "a=b,Bearer hunter2=c"}, wantErr: headers},
		{name: "header without a name", env: map[string]string{endpoint: "http://collector:4318", headers: "=hunter2"}, wantErr: headers},
		{name: "resource attributes", env: map[string]string{endpoint: "http://collector:4318", attributes: "a=b,hunter2"}, wantErr: attributes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, name := range []string{endpoint, traces, protocol, tracesProtocol, headers, tracesHeaders, attributes, exporter, "OTEL_SDK_DISABLED"} {
				t.Setenv(name, tc.env[name])
			}
			got, err := tracing.FromEnv(t.Context(), os.Getenv)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), "hunter2") {
					t.Fatalf("error = %v, want one that names %s and no password", err, tc.wantErr)
				}
				return
			}
			if err != nil || (got != nil) != tc.on {
				t.Fatalf("FromEnv = %v, %v; want tracing %t", got, err, tc.on)
			}
			if got != nil {
				_ = got.Shutdown(t.Context())
			}
		})
	}
}

// What arrives at the collector names neither the machine nor anything of the process's environment.
func TestTheCollectorLearnsNothingOfTheMachine(t *testing.T) {
	var sent bytes.Buffer
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(&sent, r.Body)
	}))
	defer collector.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	t.Setenv("POSTGRES_PASSWORD", "secret-from-the-environment")
	tr, err := tracing.FromEnv(t.Context(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	tr.Requests(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/acme", http.NoBody))
	if err := tr.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sent.String(), "stackweaver-api") {
		t.Fatal("no trace arrived, so this proves nothing")
	}
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{host, "secret-from-the-environment", "acme", "host.name", "process.", "192.0.2.1"} {
		if strings.Contains(sent.String(), private) {
			t.Errorf("the collector receives %q", private)
		}
	}
}

// Without tracing the router, the database and Redis are left exactly as they are.
func TestOffAddsNothing(t *testing.T) {
	var off *tracing.Tracing
	next := http.NewServeMux()
	if got := off.Requests(next); got != http.Handler(next) {
		t.Error("the handler is wrapped without tracing")
	}
	if err := off.Database(nil); err != nil {
		t.Error(err)
	}
	off.Redis(nil)
	if err := off.Shutdown(t.Context()); err != nil {
		t.Error(err)
	}
}

func TestRequests(t *testing.T) {
	tr, spans := recorder(t)
	m := metrics.New()
	handler := tr.Requests(m.MeasureHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/livez":
		case "/broken":
			metrics.KeepRoute(w, "/broken")
			w.WriteHeader(http.StatusBadGateway)
		case "/panic":
			panic(http.ErrAbortHandler)
		default:
			metrics.KeepRoute(w, "/organizations/:name")
			w.WriteHeader(http.StatusNotFound)
		}
	})), "/livez")
	send := func(method, path string) {
		defer func() { _ = recover() }()
		req := httptest.NewRequestWithContext(t.Context(), method, path, http.NoBody)
		req.Header.Set("Traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
		req.Header.Set("Tracestate", "vendor=secret")
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("Cookie", "session=secret")
		req.Header.Set("User-Agent", "secret")
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Host = "acme.example.test"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	send(http.MethodGet, "/organizations/acme?token=secret")
	send(http.MethodGet, "/livez")
	send(http.MethodGet, "/broken")
	send("PROPFIND", "/panic")

	ended := spans.Ended()
	if len(ended) != 3 {
		t.Fatalf("%d spans, want one for each request but the probe", len(ended))
	}
	for i, want := range []struct {
		name, method, route, code string
		status                    codes.Code
	}{
		{"GET /organizations/:name", "GET", "/organizations/:name", "404", codes.Unset},
		{"GET /broken", "GET", "/broken", "502", codes.Error},
		{"other unmatched", "other", "unmatched", "500", codes.Error},
	} {
		got := attributes(ended[i])
		if ended[i].Name() != want.name || got["http.request.method"] != want.method || got["http.route"] != want.route ||
			got["http.response.status_code"] != want.code || ended[i].Status().Code != want.status {
			t.Errorf("span %d is %q %v %v, want %+v", i, ended[i].Name(), got, ended[i].Status(), want)
		}
		if text := everything(ended[i]); strings.Contains(text, "acme") || strings.Contains(text, "secret") || strings.Contains(text, "203.0.113.9") || strings.Contains(text, "192.0.2.1") {
			t.Errorf("span %d names what was asked for: %s", i, text)
		}
		// Anyone can send a traceparent, so it becomes a link and not the parent.
		if ended[i].Parent().IsValid() || len(ended[i].Links()) != 1 ||
			ended[i].Links()[0].SpanContext.TraceID().String() != "0af7651916cd43dd8448eb211c80319c" {
			t.Errorf("span %d: parent %v, links %v", i, ended[i].Parent(), ended[i].Links())
		}
	}
	served := httptest.NewRecorder()
	m.Handler().ServeHTTP(served, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	if want := `stackweaver_http_requests_total{code="404",method="GET",route="/organizations/:name"} 1`; !strings.Contains(served.Body.String(), want) {
		t.Errorf("the metrics lost the route while tracing is on: no %s", want)
	}
}

// net/http removes the temporary files of an upload through the request it made.
func TestRequestsLeaveNoUploadBehind(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	tr, _ := recorder(t)
	server := httptest.NewServer(tr.Requests(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1); err != nil { //nolint:gosec // the test sends the form itself
			t.Error(err)
		}
		if files, _ := os.ReadDir(os.Getenv("TMPDIR")); len(files) == 0 {
			t.Error("the upload was not spooled, so this proves nothing")
		}
	})))
	defer server.Close()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "f")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(bytes.Repeat([]byte("x"), 11<<20))
	_ = form.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, &body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	server.Close()
	if files, _ := os.ReadDir(os.Getenv("TMPDIR")); len(files) != 0 {
		t.Errorf("%d temporary files are left", len(files))
	}
}

type row struct {
	ID   int
	Name string
}

func (row) TableName() string { return "organizations" }

func TestDatabase(t *testing.T) {
	tr, spans := recorder(t)
	// No server: the statements fail to connect, which is a failed statement as well.
	db, err := dbtest.OpenDialector(t, postgres.Open("host=127.0.0.1 port=1 user=u password=hunter2 dbname=d connect_timeout=1"),
		&gorm.Config{DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Database(db); err != nil {
		t.Fatal(err)
	}
	var got row
	db.Where("name = ?", "acme").First(&got)
	if n := len(spans.Started()); n != 0 {
		t.Fatalf("%d spans for a statement outside a request", n)
	}
	handler := tr.Requests(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		in := db.WithContext(r.Context())
		in.Where("name = ?", "acme").First(&got)
		in.Exec("UPDATE organizations SET name = 'acme'")
		in.Delete(&row{ID: 1})
		in.Session(&gorm.Session{DryRun: true, SkipDefaultTransaction: true}).Where("id = 1").Delete(&row{})
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))

	ended := spans.Ended()
	if len(ended) != 5 {
		t.Fatalf("%d spans, want four statements and the request", len(ended))
	}
	request := ended[4].SpanContext()
	for i, want := range []map[string]string{
		{"db.system.name": "postgresql", "db.operation.name": "SELECT", "db.collection.name": "organizations", "error.type": "connection"},
		{"db.system.name": "postgresql", "db.operation.name": "UPDATE", "error.type": "connection"},
		// Its transaction did not begin, so it never had any SQL.
		{"db.system.name": "postgresql", "db.operation.name": "DELETE", "db.collection.name": "organizations", "error.type": "connection"},
		{"db.system.name": "postgresql", "db.operation.name": "DELETE", "db.collection.name": "organizations"},
	} {
		if got := attributes(ended[i]); !maps.Equal(got, want) {
			t.Errorf("statement %d has %v, want %v", i, got, want)
		}
		if ended[i].Parent().SpanID() != request.SpanID() {
			t.Errorf("statement %d is not under the request", i)
		}
		for _, private := range []string{"acme", "hunter2", "127.0.0.1"} {
			if strings.Contains(everything(ended[i]), private) {
				t.Errorf("statement %d sends %q: %s", i, private, everything(ended[i]))
			}
		}
	}
}

func TestRedis(t *testing.T) {
	tr, spans := recorder(t)
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, Password: "hunter2"})
	t.Cleanup(func() { _ = client.Close() })
	tr.Redis(client)
	client.Get(t.Context(), "session:acme")
	if n := len(spans.Started()); n != 0 {
		t.Fatalf("%d spans for a command outside a request", n)
	}
	handler := tr.Requests(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		client.Get(r.Context(), "session:acme")
		_, _ = client.Pipelined(r.Context(), func(p redis.Pipeliner) error { //nolint:contextcheck // the commands run with the context of Pipelined
			p.Incr(r.Context(), "limit:acme")
			p.Expire(r.Context(), "limit:acme", 1)
			return nil
		})
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))
	ended := spans.Ended()
	if len(ended) != 3 {
		t.Fatalf("%d spans, want a command, a pipeline and the request", len(ended))
	}
	for i, operation := range []string{"GET", "PIPELINE"} {
		if got := attributes(ended[i]); got["db.system.name"] != "redis" || got["db.operation.name"] != operation || got["error.type"] != "connection" {
			t.Errorf("command %d has %v", i, got)
		}
		if ended[i].Parent().SpanID() != ended[2].SpanContext().SpanID() || strings.Contains(everything(ended[i]), "acme") {
			t.Errorf("command %d: parent %v, %s", i, ended[i].Parent(), everything(ended[i]))
		}
	}
	if got := attribute.NewSet(ended[1].Attributes()...); !got.HasValue("db.operation.batch.size") {
		t.Error("the pipeline does not say how many commands it had")
	}
}

// A collector that is down costs a request nothing, and the shutdown stays within its budget.
func TestAMissingCollector(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	tr, err := tracing.FromEnv(t.Context(), os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	handler := tr.Requests(http.NotFoundHandler())
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := tr.Shutdown(ctx); err == nil {
		t.Error("a shutdown that could not send the spans reports nothing")
	}
}
