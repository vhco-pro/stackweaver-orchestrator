// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import "time"

// SetRedisClientDeadline shortens each Redis consumer's connection deadline for a test and returns
// a function restoring it.
func SetRedisClientDeadline(d time.Duration) (restore func()) {
	old := redisClientDeadline
	redisClientDeadline = d
	return func() { redisClientDeadline = old }
}
