// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package objectstore

import (
	"context"
	"errors"

	"github.com/michielvha/stackweaver/core/storage"
)

// Open opens the configured backend. It returns a nil interface on error.
func Open(ctx context.Context, cfg Config) (storage.Client, error) {
	switch cfg.Backend {
	case "", "s3", "minio":
		cfg.S3.Observe = cfg.Observe
		return storage.NewClient(ctx, storage.Config{Backend: "s3", S3: cfg.S3})
	case "azure":
		client, err := newAzureClient(cfg.AzureEndpoint, cfg.AzureAccount, cfg.azureAccountKey, cfg.AzureContainer, azureOptions{observe: cfg.Observe})
		if err != nil {
			return nil, err
		}
		return client, nil
	default:
		return nil, errors.New("STORAGE_BACKEND must be s3, minio or azure")
	}
}
