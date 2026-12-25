// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"errors"
	"io"
	"log"
	"net/http"
	"runtime/debug"
	"syscall"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

// recovery answers 500 to a request whose handler panicked, and logs the kind of panic and its stack to
// out (nil means gin's default error writer) with the request's method and route alone. It stands
// in for gin's own recovery, which writes the whole request except the Authorization header, while
// a request carries credentials in its cookie, in other headers and sometimes in its query. A panic
// because the client went away has no one to answer and is logged without a stack. One with
// http.ErrAbortHandler goes on to the server, which breaks the answer off. So does one after the
// answer began: its status is sent, and an answer that ended normally would look whole.
func recovery(out io.Writer) gin.HandlerFunc {
	if out == nil {
		out = gin.DefaultErrorWriter
	}
	logger := log.New(out, "", log.LstdFlags)
	return func(c *gin.Context) {
		defer func() {
			recovered := recover()
			if recovered == nil {
				return
			}
			err, _ := recovered.(error)
			if errors.Is(err, http.ErrAbortHandler) {
				logger.Printf("[Recovery] %s %q: the answer was broken off", c.Request.Method, loggedRoute(c))
				panic(http.ErrAbortHandler)
			}
			if clientWentAway(err) {
				logger.Printf("[Recovery] %s %q: the client went away", c.Request.Method, loggedRoute(c))
				c.Abort()
				return
			}
			logger.Printf("[Recovery] %s %q panicked: %s\n%s", c.Request.Method, loggedRoute(c), failure.Panic(recovered), debug.Stack())
			if c.Writer.Written() {
				logger.Printf("[Recovery] %s %q: the answer was broken off", c.Request.Method, loggedRoute(c))
				panic(http.ErrAbortHandler)
			}
			c.AbortWithStatus(http.StatusInternalServerError)
		}()
		c.Next()
	}
}

// clientWentAway reports whether err says the connection to the client is gone.
func clientWentAway(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}
