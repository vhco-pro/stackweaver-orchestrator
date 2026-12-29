// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package health

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
)

// OrchestratorHandler serves probes over the watchdog and the database readiness check.
func OrchestratorHandler(watch *watchdog.Watchdog, readiness *Readiness) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, req *http.Request) {
		if !watch.Live() {
			write(w, req, http.StatusServiceUnavailable, []byte(`{"status":"unavailable","failing":["watchdog"]}`))
			return
		}
		write(w, req, http.StatusOK, okBody)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, req *http.Request) {
		if watch.State() != watchdog.Running {
			write(w, req, http.StatusServiceUnavailable, []byte(`{"status":"unavailable","failing":["orchestrator"]}`))
			return
		}
		readiness.ServeHTTP(w, req)
	})
	return mux
}

// Serve starts a probe listener and returns a function that shuts it down.
func Serve(ctx context.Context, addr string, handler http.Handler) (func(), error) {
	var listen net.ListenConfig
	ln, err := listen.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listening for health checks on %s: %w", addr, err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(ln) }()
	return func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}, nil
}
