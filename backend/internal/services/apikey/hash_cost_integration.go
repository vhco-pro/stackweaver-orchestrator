// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package apikey

import "golang.org/x/crypto/bcrypt"

// hashCost is the cheapest cost bcrypt accepts. The integration suites mint and check thousands of
// tokens, and none of them tests the cost. No released binary is built with the integration tag.
const hashCost = bcrypt.MinCost
