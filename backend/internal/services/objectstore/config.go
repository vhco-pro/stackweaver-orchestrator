// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package objectstore

import (
	"os"

	"github.com/michielvha/stackweaver/core/storage"
)

// Config selects the API's object storage backend and its settings.
type Config struct {
	Backend             string
	S3                  storage.S3Config
	AzureAccount        string
	AzureEndpoint       string
	AzureContainer      string
	AllowMissingObjects bool
	// Observe, when set, is told how every request to the store went.
	Observe storage.ObserveRequest

	azureAccountKey string
}

// ConfigFromEnv reads the settings for the selected backend.
func ConfigFromEnv() Config {
	cfg := Config{
		Backend:             os.Getenv("STORAGE_BACKEND"),
		AllowMissingObjects: os.Getenv("STORAGE_ALLOW_MISSING_OBJECTS") == "true",
	}
	switch cfg.Backend {
	case "", "s3", "minio":
		s3 := storage.ConfigFromEnv()
		cfg.Backend, cfg.S3 = s3.Backend, s3.S3
	case "azure":
		cfg.AzureAccount = os.Getenv("STORAGE_AZURE_ACCOUNT")
		cfg.AzureEndpoint = os.Getenv("STORAGE_AZURE_ENDPOINT")
		if cfg.AzureEndpoint == "" && cfg.AzureAccount != "" {
			cfg.AzureEndpoint = "https://" + cfg.AzureAccount + ".blob.core.windows.net"
		}
		cfg.AzureContainer = os.Getenv("STORAGE_BUCKET")
		cfg.azureAccountKey = os.Getenv("STORAGE_AZURE_ACCOUNT_KEY")
	}
	return cfg
}
