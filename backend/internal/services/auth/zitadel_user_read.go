// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"encoding/json"
	"errors"
	"fmt"
)

// zitadelUser is what a 200 answer to GET /v2/users/{id} says about a user: the state both the
// browser liveness check and the identity sweep judge, and the profile the liveness check refreshes
// (#1128, D3).
type zitadelUser struct {
	State         string
	Human         bool
	Email         string
	EmailVerified bool
	GivenName     string
	FamilyName    string
	DisplayName   string
	AvatarURL     string
}

var errNoUserState = errors.New("the user read has no user state")

// parseZitadelUser parses a 200 user read. It answers only when user.state is a non-empty string; a
// body that is not JSON, or has no state, is an error, which both callers treat as no answer, never
// as a state.
func parseZitadelUser(body []byte) (zitadelUser, error) {
	var parsed struct {
		User struct {
			State *string `json:"state"`
			Human *struct {
				Profile struct {
					GivenName   string `json:"givenName"`
					FamilyName  string `json:"familyName"`
					DisplayName string `json:"displayName"`
					AvatarURL   string `json:"avatarUrl"`
				} `json:"profile"`
				Email struct {
					Email      string `json:"email"`
					IsVerified bool   `json:"isVerified"`
				} `json:"email"`
			} `json:"human"`
		} `json:"user"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return zitadelUser{}, fmt.Errorf("parsing the user read: %w", err)
	}
	if parsed.User.State == nil || *parsed.User.State == "" {
		return zitadelUser{}, errNoUserState
	}
	u := zitadelUser{State: *parsed.User.State}
	if h := parsed.User.Human; h != nil {
		u.Human = true
		u.Email, u.EmailVerified = h.Email.Email, h.Email.IsVerified
		u.GivenName, u.FamilyName = h.Profile.GivenName, h.Profile.FamilyName
		u.DisplayName, u.AvatarURL = h.Profile.DisplayName, h.Profile.AvatarURL
	}
	return u, nil
}
