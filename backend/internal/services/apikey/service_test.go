// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apikey

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// TestCreateAPIKey_RejectsUnboundScopes verifies the single-org token invariant
// at creation: a key with no scopes, or with scopes that do not resolve to an
// organization, must be rejected. All of these cases return before any
// repository access, so a Service with nil repositories is sufficient.
func TestCreateAPIKey_RejectsUnboundScopes(t *testing.T) {
	svc := NewService(nil, nil, nil, nil)
	userID := uuid.New()

	cases := []struct {
		name   string
		scopes []string
		// wantErrContains is a substring expected in the returned error.
		wantErrContains string
	}{
		{
			name:            "nil scopes",
			scopes:          nil,
			wantErrContains: "at least one scope",
		},
		{
			name:            "empty scopes",
			scopes:          []string{},
			wantErrContains: "at least one scope",
		},
		{
			name:            "legacy bare permission",
			scopes:          []string{"read"},
			wantErrContains: "exactly one organization",
		},
		{
			name:            "user scope",
			scopes:          []string{"user:read"},
			wantErrContains: "exactly one organization",
		},
		{
			name:            "wildcard",
			scopes:          []string{"*"},
			wantErrContains: "wildcard scopes are not permitted",
		},
		{
			name:            "wildcard permission on org scope",
			scopes:          []string{"org:" + uuid.New().String() + ":*"},
			wantErrContains: "wildcard scopes are not permitted",
		},
		// A launcher token is minted only at registration (CreateRunnerToken). A key that names a
		// runner would act as that launcher on the control plane.
		{
			name:            "runner scope beside an org scope",
			scopes:          []string{"org:" + uuid.New().String() + ":read", "runner:" + uuid.New().String() + ":jobs"},
			wantErrContains: "launcher scopes are only issued at launcher registration",
		},
		{
			name:            "registration permission on a project scope",
			scopes:          []string{"project:" + uuid.New().String() + ":runner:register"},
			wantErrContains: "runner:register is an organization permission",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, plain, err := svc.CreateAPIKey(userID, "test-key", tc.scopes, nil)
			if err == nil {
				t.Fatalf("expected error for scopes %v, got nil (key=%v plain=%q)", tc.scopes, key, plain)
			}
			if key != nil || plain != "" {
				t.Fatalf("expected no key on rejection, got key=%v plain=%q", key, plain)
			}
			if !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErrContains)
			}
			// A refused scope is the caller's to correct, and is told apart from any other failure.
			if !errors.Is(err, ErrInvalidScope) {
				t.Errorf("error %q is not ErrInvalidScope", err.Error())
			}
		})
	}
}

// TestCreateAPIKey_AScopeThatDoesNotParseIsNotQuoted: the refusal names the form a scope takes and
// does not repeat what the caller sent.
func TestCreateAPIKey_AScopeThatDoesNotParseIsNotQuoted(t *testing.T) {
	svc := NewService(nil, nil, nil, nil)
	const typed = "org:not-a-uuid-<script>:read"
	_, _, err := svc.CreateAPIKey(uuid.New(), "test-key", []string{typed}, nil)
	if !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("error = %v, want ErrInvalidScope", err)
	}
	if strings.Contains(err.Error(), "not-a-uuid") || strings.Contains(err.Error(), "script") {
		t.Errorf("the refusal repeats the scope the caller sent: %q", err.Error())
	}
}
