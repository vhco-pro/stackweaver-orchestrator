// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !integration

package apikey

import "golang.org/x/crypto/bcrypt"

// hashCost is the bcrypt cost of a stored API key. Only the integration test build changes it
// (hash_cost_integration.go).
const hashCost = bcrypt.DefaultCost
