// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
)

// KeyQueues are the queues in which requests for one record wait in memory instead of on a pooled
// connection each. An API replica has one of each, shared by every handler of its family. A nil queue
// runs its requests at once.
type KeyQueues struct {
	// JobReports queues the output and events of an Ansible job by the job's ID.
	JobReports *keyqueue.Queue
	// WebhookCaptures queues the runs that deliveries create by workspace ID.
	WebhookCaptures *keyqueue.Queue
	// WaitingDeliveries limits the bytes of the deliveries that WebhookCaptures keeps waiting, for each
	// organization and for the replica.
	WaitingDeliveries *keyqueue.Budget
	// InventoryDeletes queues the deletes of an inventory by its ID.
	InventoryDeletes *keyqueue.Queue
	// ConnectionRemovals queues the removals of a VCS connection by its ID.
	ConnectionRemovals *keyqueue.Queue
}

// The longest that a job report waits and is stored, and that a delete waits for its record. The
// executor gives a report up after 10 seconds.
const (
	jobReportTimeout = 8 * time.Second
	deleteTimeout    = 10 * time.Second
	maxKeyWaiters    = 64
)

// The most that the waiting deliveries of an organization, and of all of them, take of a replica's memory
// by the size of their payloads. One organization has room for GitHub's largest payload or some 500 usual
// ones, and all together stay well under the 512 MiB an API pod gets by default.
const (
	maxOrganizationDeliveryBytes = 32 << 20
	maxDeliveryBytes             = 96 << 20
)

// NewKeyQueues returns the queues of one API replica. Captures have no limit on waiters, because each ends
// with its own timeout. The deliveries they belong to are limited as they come in, so that one is refused
// whole, and its sender told, before any of its runs is created.
func NewKeyQueues() KeyQueues {
	return KeyQueues{
		JobReports:         keyqueue.New("job report", keyqueue.Options{MaxWaiters: maxKeyWaiters, Timeout: jobReportTimeout}),
		WebhookCaptures:    keyqueue.New("webhook capture", keyqueue.Options{}),
		WaitingDeliveries:  keyqueue.NewBudget(maxOrganizationDeliveryBytes, maxDeliveryBytes),
		InventoryDeletes:   keyqueue.New("inventory delete", keyqueue.Options{MaxWaiters: maxKeyWaiters, Timeout: deleteTimeout}),
		ConnectionRemovals: keyqueue.New("VCS connection removal", keyqueue.Options{MaxWaiters: maxKeyWaiters, Timeout: deleteTimeout}),
	}
}

// WithKeyQueues replaces the queues of NewKeyQueues, for a test that watches them, shortens their
// limits or, with a zero KeyQueues, does without them.
func WithKeyQueues(queues KeyQueues) Option {
	return func(c *setupConfig) { c.keyQueues = queues }
}
