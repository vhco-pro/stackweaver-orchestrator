// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tracing

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"

	"github.com/michielvha/stackweaver/core/dbconn"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"gorm.io/gorm"
)

const spanKey = "stackweaver:span"

var (
	statements = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "SET", "LOCK", "SAVEPOINT", "ROLLBACK"}
	// plainTable keeps a table expression, which can hold more than a name, out of a span.
	plainTable = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// Database gives each statement that runs on db within a request's context a span under the request.
// It changes db, so call it before db serves requests.
func (t *Tracing) Database(db *gorm.DB) error {
	if t == nil {
		return nil
	}
	c := db.Callback()
	const before, after = "stackweaver:trace_start", "stackweaver:trace_end"
	err := errors.Join(
		c.Create().Before("gorm:create").Register(before, t.startStatement), c.Create().After("gorm:create").Register(after, endStatement("INSERT")),
		c.Query().Before("gorm:query").Register(before, t.startStatement), c.Query().After("gorm:query").Register(after, endStatement("SELECT")),
		c.Update().Before("gorm:update").Register(before, t.startStatement), c.Update().After("gorm:update").Register(after, endStatement("UPDATE")),
		c.Delete().Before("gorm:delete").Register(before, t.startStatement), c.Delete().After("gorm:delete").Register(after, endStatement("DELETE")),
		c.Row().Before("gorm:row").Register(before, t.startRows), c.Row().After("gorm:row").Register(after, endRows),
		c.Raw().Before("gorm:raw").Register(before, t.startStatement), c.Raw().After("gorm:raw").Register(after, endStatement("other")),
	)
	if err != nil {
		return fmt.Errorf("tracing the database statements: %w", err)
	}
	return nil
}

func (t *Tracing) startStatement(db *gorm.DB) {
	if _, span, ok := t.start(db.Statement.Context, "postgresql"); ok {
		db.InstanceSet(spanKey, span)
	}
}

// endStatement ends the span of a statement. unbuilt names one that failed before it had any SQL, as a
// write does whose transaction does not begin.
func endStatement(unbuilt string) func(*gorm.DB) {
	return func(db *gorm.DB) {
		value, _ := db.InstanceGet(spanKey)
		span, ok := value.(trace.Span)
		if !ok {
			return
		}
		describe(span, db, unbuilt)
		err := db.Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			err = nil // no row is an answer
		}
		end(span, err)
	}
}

// describe names the span of a statement after its operation and its table.
func describe(span trace.Span, db *gorm.DB, operation string) {
	// No more of the statement than its first word leaves the process.
	if words := strings.Fields(db.Statement.SQL.String()); len(words) > 0 {
		operation = oneOf(strings.ToUpper(words[0]), statements)
	}
	name := operation
	span.SetAttributes(attribute.String("db.system.name", "postgresql"), attribute.String("db.operation.name", operation))
	if table := db.Statement.Table; plainTable.MatchString(table) {
		name += " " + table
		span.SetAttributes(attribute.String("db.collection.name", table))
	}
	span.SetName(name)
}

// rowsRead is a statement whose rows its caller reads, after gorm returned them. Its span ends when the
// driver is done with them, so that it has the time of the reading and a failure during it.
type rowsRead struct {
	span trace.Span
	// before is the context the statement had, which gorm may use for the next one.
	before context.Context //nolint:containedctx // it is put back when the statement returns

	mu       sync.Mutex // rows are closed on another goroutine when their context ends
	reading  bool
	returned bool
	err      error
}

// Started implements dbconn.QueryObserver.
func (r *rowsRead) Started() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reading, r.err = true, nil
}

// Ended implements dbconn.QueryObserver. Until gorm returned, the statement can still be tried again.
func (r *rowsRead) Ended(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reading, r.err = false, err
	if r.returned {
		end(r.span, err)
	}
}

func (t *Tracing) startRows(db *gorm.DB) {
	before := db.Statement.Context
	if ctx, span, ok := t.start(before, "postgresql"); ok {
		read := &rowsRead{span: span, before: before}
		db.Statement.Context = dbconn.ObserveQuery(ctx, read)
		db.InstanceSet(spanKey, read)
	}
}

func endRows(db *gorm.DB) {
	value, _ := db.InstanceGet(spanKey)
	read, ok := value.(*rowsRead)
	if !ok {
		return
	}
	db.Statement.Context = read.before
	describe(read.span, db, "other")
	read.mu.Lock()
	defer read.mu.Unlock()
	read.returned = true
	if read.reading {
		return
	}
	// It never reached the server, or it is over already.
	err := cmp.Or(db.Error, read.err)
	if row, ok := db.Statement.Dest.(*sql.Row); ok && err == nil {
		err = row.Err()
	}
	end(read.span, err)
}

func end(span trace.Span, err error) {
	if err != nil {
		span.SetAttributes(attribute.String("error.type", errorClass(err)))
		span.SetStatus(codes.Error, "")
	}
	span.End()
}

// Redis gives each command client runs within a request's context a span under the request. Call it
// before client serves requests.
func (t *Tracing) Redis(client *redis.Client) {
	if t != nil && client != nil {
		client.AddHook(redisHook{t})
	}
}

type redisHook struct{ t *Tracing }

func (h redisHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) { return next(ctx, network, addr) }
}

func (h redisHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		return h.traced(ctx, strings.ToUpper(cmd.Name()), 0, func(ctx context.Context) error { return next(ctx, cmd) })
	}
}

func (h redisHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		return h.traced(ctx, "PIPELINE", len(cmds), func(ctx context.Context) error { return next(ctx, cmds) })
	}
}

func (h redisHook) traced(ctx context.Context, operation string, batch int, run func(context.Context) error) error {
	ctx, span, ok := h.t.start(ctx, operation)
	if !ok {
		return run(ctx)
	}
	span.SetAttributes(attribute.String("db.system.name", "redis"), attribute.String("db.operation.name", operation))
	if batch > 0 {
		span.SetAttributes(attribute.Int("db.operation.batch.size", batch))
	}
	err := run(ctx)
	if errors.Is(err, redis.Nil) {
		end(span, nil) // the key is not there, which is an answer
	} else {
		end(span, err)
	}
	return err
}
