// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
)

// routeKey is the context key of the route the request log writes.
const routeKey = "logged_route"

// loggedRoute is what a log holds of a request's path: the template of the route that took it. The
// path itself can carry a credential, as a run's log-read-url does, and so can one no route takes,
// such as that URL mistyped.
func loggedRoute(c *gin.Context) string {
	if route := c.FullPath(); route != "" {
		return route
	}
	return "(no route)"
}

// keepRoute hands the request log its route, which gin does not pass to a formatter, and the metrics
// the template of the route, when one took the request.
func keepRoute(c *gin.Context) {
	c.Set(routeKey, loggedRoute(c))
	if template := c.FullPath(); template != "" {
		metrics.KeepRoute(c.Writer, template)
	}
}

// requestLog writes one line per request to out (nil means gin's default writer). It skips the
// probe paths, which the kubelet and Compose call every few seconds, and leaves out the query,
// which carries a credential on some requests (an OAuth provider's authorization code, for one),
// and the text of errors, which can quote either.
func requestLog(out io.Writer) gin.HandlerFunc {
	return gin.LoggerWithConfig(gin.LoggerConfig{Output: out, SkipPaths: probePaths, Formatter: func(p gin.LogFormatterParams) string {
		route, _ := p.Keys[routeKey].(string)
		return fmt.Sprintf("[GIN] %s | %3d | %13v | %15s | %-7s %q\n",
			p.TimeStamp.Format("2006/01/02 - 15:04:05"), p.StatusCode, p.Latency.Truncate(time.Microsecond), p.ClientIP, p.Method, route)
	}})
}

// debugLog is gin's debug output without the addresses of a redirect. gin redirects a path that only
// a trailing slash keeps from its route before any middleware runs, and in debug mode prints the
// address it came from and the one it goes to, query included.
func debugLog(format string, values ...any) {
	if strings.HasPrefix(format, "redirecting request") && len(values) > 0 {
		format, values = "redirecting request %d", values[:1]
	}
	_, _ = fmt.Fprintf(gin.DefaultWriter, "[GIN-debug] "+strings.TrimSuffix(format, "\n")+"\n", values...)
}
