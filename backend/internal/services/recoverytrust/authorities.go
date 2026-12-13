// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package recoverytrust loads the installation's public runtime authorities.
package recoverytrust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	supervisorRole  = "supervisor"
	independentRole = "independent"
)

type Scope struct {
	OrganizationID uuid.UUID `json:"organization_id"`
	PoolID         uuid.UUID `json:"pool_id"`
	Driver         string    `json:"driver"`
	AuthorityID    string    `json:"authority_id"`
}

type authority struct {
	Scope
	Role      string `json:"role"`
	PublicKey []byte `json:"public_key"`
}

type Registry struct {
	supervisors map[Scope]ed25519.PublicKey
	independent map[Scope]ed25519.PublicKey
}

type Keys struct {
	keys map[Scope]ed25519.PublicKey
}

func Load(path string) (*Registry, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // The runtime authority registry is optional until the installation provisions trust.
	}
	file, err := os.Open(path) //nolint:gosec // the installation sets the trust file path
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Size() > 1<<20 {
		return nil, errors.New("runtime authority configuration must be a protected regular file")
	}
	var entries []authority
	dec := json.NewDecoder(io.LimitReader(file, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("read runtime authorities: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("runtime authorities must be one document")
	}
	reg := &Registry{supervisors: map[Scope]ed25519.PublicKey{}, independent: map[Scope]ed25519.PublicKey{}}
	for _, entry := range entries {
		if err := reg.add(entry); err != nil {
			return nil, err
		}
	}
	for _, public := range reg.supervisors {
		for _, independent := range reg.independent {
			if bytes.Equal(public, independent) {
				return nil, errors.New("placement isolation authority keys must be independent of supervisor keys")
			}
		}
	}
	return reg, nil
}

func (r *Registry) add(entry authority) error {
	if entry.OrganizationID == uuid.Nil || entry.PoolID == uuid.Nil || len(entry.AuthorityID) == 0 ||
		len(entry.AuthorityID) > 128 || len(entry.PublicKey) != ed25519.PublicKeySize {
		return errors.New("invalid runtime authority")
	}
	switch entry.Driver {
	case "inprocess", "container", "kubernetes":
	default:
		return errors.New("unknown runtime authority driver")
	}
	var table map[Scope]ed25519.PublicKey
	switch entry.Role {
	case supervisorRole:
		table = r.supervisors
	case independentRole:
		table = r.independent
	default:
		return errors.New("unknown runtime authority role")
	}
	if _, exists := table[entry.Scope]; exists {
		return errors.New("duplicate runtime authority")
	}
	table[entry.Scope] = entry.PublicKey
	return nil
}

func (r *Registry) Supervisors() Keys {
	return Keys{keys: r.supervisors}
}

func (r *Registry) Independent() Keys {
	return Keys{keys: r.independent}
}

func (k Keys) Key(ctx context.Context, organization, pool uuid.UUID, driver, authority string) ed25519.PublicKey {
	if ctx.Err() != nil {
		return nil
	}
	return bytes.Clone(k.keys[Scope{OrganizationID: organization, PoolID: pool, Driver: driver, AuthorityID: authority}])
}

// Ready requires the supervisor to have committed a durable reservation for
// the exact proposed hold before the API can authorize its physical scope.
func (k Keys) Ready(ctx context.Context, proof runnercontract.MutationPreparation) bool {
	holdID, holdErr := uuid.Parse(proof.HoldID)
	reservationID, resErr := uuid.Parse(proof.RecoveryReservationID)
	_, scopeOK := runnercontract.ParseMutationRuntimeIdentity(proof.Driver, proof.RuntimeIdentity)
	return ctx.Err() == nil && scopeOK && holdErr == nil && resErr == nil && holdID != uuid.Nil && reservationID == holdID
}
