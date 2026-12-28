// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/repository"
)

func TestRegistryPublishDeadlinePrecedesDisposal(t *testing.T) {
	if registryPublishDeadline != 15*time.Minute || registryPublishDeadline >= repository.RegistryStorageReservationLifetime {
		t.Errorf("publish deadline = %s, reservation lifetime = %s; want fifteen minutes and a longer reservation",
			registryPublishDeadline, repository.RegistryStorageReservationLifetime)
	}
}
