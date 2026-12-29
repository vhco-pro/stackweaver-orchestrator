// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import "testing"

// TestParseZitadelUser: the user read the liveness check and the identity sweep share answers only
// when user.state is a non-empty string (#1128, D3, AC-18). Anything else is no answer, never a
// state, so a malformed 200 can neither end a session nor suspend a user's tokens.
func TestParseZitadelUser(t *testing.T) {
	for name, body := range map[string]string{
		"empty object":   `{}`,
		"empty user":     `{"user":{}}`,
		"empty state":    `{"user":{"state":""}}`,
		"null state":     `{"user":{"state":null}}`,
		"numeric state":  `{"user":{"state":5}}`,
		"not JSON":       `<html>`,
		"empty response": ``,
	} {
		t.Run(name, func(t *testing.T) {
			if u, err := parseZitadelUser([]byte(body)); err == nil {
				t.Fatalf("parseZitadelUser(%s) = %+v, want no answer", body, u)
			}
		})
	}

	u, err := parseZitadelUser([]byte(`{"user":{"userId":"z","state":"USER_STATE_ACTIVE","human":{
		"profile":{"givenName":"Ada","familyName":"Lovelace","displayName":"Ada L","avatarUrl":"https://img/a.png"},
		"email":{"email":"ada@example.com","isVerified":true}}}}`))
	if err != nil {
		t.Fatalf("a valid read: %v", err)
	}
	want := zitadelUser{
		State: "USER_STATE_ACTIVE", Human: true, Email: "ada@example.com", EmailVerified: true,
		GivenName: "Ada", FamilyName: "Lovelace", DisplayName: "Ada L", AvatarURL: "https://img/a.png",
	}
	if u != want {
		t.Fatalf("parseZitadelUser = %+v, want %+v", u, want)
	}

	machine, err := parseZitadelUser([]byte(`{"user":{"state":"USER_STATE_LOCKED","machine":{}}}`))
	if err != nil || machine.State != "USER_STATE_LOCKED" || machine.Human {
		t.Fatalf("a machine user's read = %+v, %v", machine, err)
	}
}
