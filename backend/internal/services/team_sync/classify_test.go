// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package team_sync

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	declaredIDP   = "idp-declared"
	undeclaredIDP = "idp-undeclared"
)

// obj is a JSON object in a test payload.
type obj = map[string]any

// jwt is an unsigned token carrying claims; Zitadel verified the real one.
func jwt(t *testing.T, claims any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return rawJWT(payload)
}

func rawJWT(payload []byte) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(payload) + ".c2lnbmF0dXJl"
}

// intentBody is Zitadel's answer to retrieving an intent, with info as its idpInformation.
func intentBody(t *testing.T, info any) []byte {
	t.Helper()
	body, err := json.Marshal(obj{
		"details":        obj{"sequence": "7", "changeDate": "2026-11-22T10:00:00.123456Z", "resourceOwner": "org"},
		"idpInformation": info,
		"userId":         "zitadel-user",
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// from is the idpInformation of an answer from idp, holding the given containers.
func from(idp string, containers obj) obj {
	info := obj{"idpId": idp, "userId": "external-user", "userName": "someone"}
	maps.Copy(info, containers)
	return info
}

func TestClassifyIntent(t *testing.T) {
	idToken := func(claims any) obj { return obj{"oauth": obj{"idToken": jwt(t, claims)}} }
	raw := func(claims obj) obj { return obj{"rawInformation": claims} }
	const opaque = "opaque-access-token"

	tests := []struct {
		name string
		info any
		// groups is the authoritative set; nil means the answer is not authoritative, for reason.
		groups []string
		reason Reason
	}{
		// Rule 1: no provider.
		{"no idpId", obj{"rawInformation": obj{"groups": []string{"a"}}}, nil, ReasonNoProvider},
		{"empty idpId", from("", raw(obj{"groups": []string{"a"}})), nil, ReasonNoProvider},
		{"idpId of another type", obj{"idpId": 12, "rawInformation": obj{"groups": []string{"a"}}}, nil, ReasonNoProvider},
		{"no idpInformation", nil, nil, ReasonNoProvider},

		// Rule 2: overage, wherever it is signalled and whatever else the answer holds.
		{"hasgroups in the ID token", from(declaredIDP, idToken(obj{"hasgroups": true})), nil, ReasonOverage},
		{"claim names with groups", from(declaredIDP, idToken(obj{"_claim_names": obj{"groups": "src1"}})), nil, ReasonOverage},
		{"claim names of another shape", from(declaredIDP, idToken(obj{"_claim_names": `{"groups":"src1"}`})), nil, ReasonOverage},
		{"claim sources", from(declaredIDP, idToken(obj{"_claim_sources": obj{"src1": obj{"endpoint": "https://graph.example"}}})), nil, ReasonOverage},
		{"overage in raw information", from(declaredIDP, raw(obj{"hasgroups": true})), nil, ReasonOverage},
		{"overage in the raw user", from(declaredIDP, raw(obj{"User": obj{"hasgroups": true}})), nil, ReasonOverage},
		{"overage in an access token after a valid claim", from(undeclaredIDP, obj{
			"rawInformation": obj{"groups": []string{"a"}},
			"access":         obj{"access_token": jwt(t, obj{"hasgroups": true})},
		}), nil, ReasonOverage},
		{"overage beside an unreadable token", from(declaredIDP, obj{
			"oauth": obj{"idToken": "abc", "accessToken": jwt(t, obj{"hasgroups": true})},
		}), nil, ReasonOverage},
		{"claim names without groups", from(undeclaredIDP, idToken(obj{"_claim_names": obj{"address": "src1"}, "groups": []string{"a"}})), []string{"a"}, ""},

		// Rule 3: an unreadable source, wherever it is.
		{"oauth is a string", from(declaredIDP, obj{"oauth": "token"}), nil, ReasonUnreadable},
		{"oauth is an array", from(declaredIDP, obj{"oauth": []string{"token"}}), nil, ReasonUnreadable},
		{"access is a number", from(declaredIDP, obj{"access": 4}), nil, ReasonUnreadable},
		{"raw information is a string", from(declaredIDP, obj{"rawInformation": "e30="}), nil, ReasonUnreadable},
		{"raw information is an array", from(declaredIDP, obj{"rawInformation": []any{}}), nil, ReasonUnreadable},
		{"raw user is a string", from(declaredIDP, raw(obj{"User": "someone"})), nil, ReasonUnreadable},
		{"ID token is a number", from(declaredIDP, obj{"oauth": obj{"idToken": 7}}), nil, ReasonUnreadable},
		{"access token is an object", from(declaredIDP, obj{"access": obj{"accessToken": obj{}}}), nil, ReasonUnreadable},
		{"ID token is not a JWT", from(declaredIDP, obj{"oauth": obj{"id_token": "abc"}}), nil, ReasonUnreadable},
		{"ID token payload is not base64", from(declaredIDP, obj{"oauth": obj{"idToken": "e30.%%%.sig"}}), nil, ReasonUnreadable},
		{"ID token payload is an array", from(declaredIDP, idToken([]string{"a"})), nil, ReasonUnreadable},
		{"ID token payload is null", from(declaredIDP, idToken(nil)), nil, ReasonUnreadable},
		{"access token with three parts and no JSON", from(declaredIDP, obj{"oauth": obj{"accessToken": rawJWT([]byte("not json"))}}), nil, ReasonUnreadable},
		{"unreadable ID token after a valid empty claim", from(undeclaredIDP, obj{
			"rawInformation": obj{"groups": []string{}}, "oauth": obj{"idToken": "e30.%%%.sig"},
		}), nil, ReasonUnreadable},
		{"unreadable raw information before a valid ID token", from(undeclaredIDP, obj{
			"rawInformation": "?", "oauth": obj{"idToken": jwt(t, obj{"groups": []string{"a"}})},
		}), nil, ReasonUnreadable},

		// Rule 4: a malformed deciding claim. A later valid claim does not rescue it.
		{"null groups, undeclared", from(undeclaredIDP, raw(obj{"groups": nil})), nil, ReasonMalformed},
		{"null groups, declared", from(declaredIDP, raw(obj{"groups": nil})), nil, ReasonMalformed},
		{"null groups before a valid ID token, undeclared", from(undeclaredIDP, obj{
			"rawInformation": obj{"groups": nil}, "oauth": obj{"idToken": jwt(t, obj{"groups": []string{"a"}})},
		}), nil, ReasonMalformed},
		{"null groups before a valid ID token, declared", from(declaredIDP, obj{
			"rawInformation": obj{"groups": nil}, "oauth": obj{"idToken": jwt(t, obj{"groups": []string{"a"}})},
		}), nil, ReasonMalformed},
		{"null groups before a valid claim of the same source", from(undeclaredIDP, raw(obj{"groups": nil, "cognito:groups": []string{"a"}})), nil, ReasonMalformed},
		{"null cognito groups", from(declaredIDP, idToken(obj{"cognito:groups": nil})), nil, ReasonMalformed},
		{"realm access is a string", from(declaredIDP, idToken(obj{"realm_access": "roles"})), nil, ReasonMalformed},
		{"realm access is null", from(declaredIDP, idToken(obj{"realm_access": nil})), nil, ReasonMalformed},
		{"realm access roles are null", from(declaredIDP, idToken(obj{"realm_access": obj{"roles": nil}})), nil, ReasonMalformed},
		{"a member that is not a string", from(declaredIDP, raw(obj{"groups": []any{"a", 1}})), nil, ReasonMalformed},
		{"an empty member", from(declaredIDP, raw(obj{"groups": []string{"a", ""}})), nil, ReasonMalformed},
		{"an empty string", from(declaredIDP, raw(obj{"groups": ""})), nil, ReasonMalformed},
		{"an object", from(declaredIDP, raw(obj{"groups": obj{"x": 1}})), nil, ReasonMalformed},

		// Rule 5: no group claim.
		{"no claim, undeclared", from(undeclaredIDP, idToken(obj{"sub": "1"})), nil, ReasonMissing},
		{"only generic roles", from(undeclaredIDP, idToken(obj{"roles": []string{"a"}})), nil, ReasonMissing},
		{"only a generic group", from(undeclaredIDP, raw(obj{"group": "a"})), nil, ReasonMissing},
		{"no containers, undeclared", from(undeclaredIDP, nil), nil, ReasonMissing},
		{"no claim, declared", from(declaredIDP, idToken(obj{"sub": "1"})), []string{}, ""},
		{"only generic roles, declared", from(declaredIDP, idToken(obj{"roles": []string{"a"}})), []string{}, ""},
		{"realm access without roles, declared", from(declaredIDP, idToken(obj{"realm_access": obj{}})), []string{}, ""},

		// Absent is not unreadable: a missing or null container or token, and an empty token.
		{"null containers, declared", from(declaredIDP, obj{"rawInformation": nil, "oauth": nil, "access": nil}), []string{}, ""},
		{"null raw user, declared", from(declaredIDP, raw(obj{"User": nil})), []string{}, ""},
		{"null tokens, declared", from(declaredIDP, obj{"oauth": obj{"idToken": nil, "accessToken": nil}}), []string{}, ""},
		{"empty tokens, declared", from(declaredIDP, obj{"oauth": obj{"idToken": "", "accessToken": ""}}), []string{}, ""},
		{"null containers, undeclared", from(undeclaredIDP, obj{"rawInformation": nil, "oauth": nil}), nil, ReasonMissing},
		{"empty ID token before a valid one", from(undeclaredIDP, obj{
			"oauth": obj{"idToken": ""}, "access": obj{"idToken": jwt(t, obj{"groups": []string{"a"}})},
		}), []string{"a"}, ""},

		// Supported shapes.
		{"raw groups beside roles", from(undeclaredIDP, raw(obj{"groups": []string{"a", "b"}, "roles": []string{"r"}})), []string{"a", "b"}, ""},
		{"raw roles, ID token groups", from(undeclaredIDP, obj{
			"rawInformation": obj{"roles": []string{"r"}}, "oauth": obj{"idToken": jwt(t, obj{"groups": []string{"a"}})},
		}), []string{"a"}, ""},
		{"opaque access token", from(undeclaredIDP, obj{
			"oauth": obj{"idToken": jwt(t, obj{"groups": []string{"a"}}), "accessToken": opaque},
		}), []string{"a"}, ""},
		{"groups under the raw user", from(undeclaredIDP, raw(obj{"User": obj{"groups": []string{"a"}}})), []string{"a"}, ""},
		{"raw information before its user", from(undeclaredIDP, raw(obj{"groups": []string{"a"}, "User": obj{"groups": []string{"b"}}})), []string{"a"}, ""},
		{"oauth ID token before access ID token", from(undeclaredIDP, obj{
			"oauth": obj{"idToken": jwt(t, obj{"groups": []string{}})}, "access": obj{"idToken": jwt(t, obj{"groups": []string{"a"}})},
		}), []string{}, ""},
		{"every ID token before any access token", from(undeclaredIDP, obj{
			"oauth": obj{"accessToken": jwt(t, obj{"groups": []string{"b"}})}, "access": obj{"id_token": jwt(t, obj{"groups": []string{"a"}})},
		}), []string{"a"}, ""},
		{"snake case access token", from(undeclaredIDP, obj{"access": obj{"access_token": jwt(t, obj{"groups": []string{"a"}})}}), []string{"a"}, ""},
		{"cognito groups", from(undeclaredIDP, idToken(obj{"cognito:groups": []string{"a"}})), []string{"a"}, ""},
		{"keycloak realm roles", from(undeclaredIDP, idToken(obj{"realm_access": obj{"roles": []string{"a"}}})), []string{"a"}, ""},
		{"one group as a string", from(undeclaredIDP, raw(obj{"groups": "a"})), []string{"a"}, ""},
		{"a valid empty list", from(undeclaredIDP, idToken(obj{"groups": []string{}})), []string{}, ""},
		{"malformed claim after the deciding one", from(undeclaredIDP, obj{
			"oauth": obj{"idToken": jwt(t, obj{"groups": []string{"a"}}), "accessToken": jwt(t, obj{"groups": 4})},
		}), []string{"a"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyIntent(intentBody(t, tt.info), map[string]bool{declaredIDP: true})
			if got.Authoritative != (tt.groups != nil) || got.Reason != tt.reason || !slices.Equal(got.Groups, tt.groups) {
				t.Errorf("got %+v, want groups %v, reason %q", got, tt.groups, tt.reason)
			}
			info, _ := tt.info.(obj)
			if want, _ := info["idpId"].(string); got.ProviderID != want {
				t.Errorf("provider = %q, want %q", got.ProviderID, want)
			}
		})
	}
}

func TestClassifyIntent_BodyItCannotUse(t *testing.T) {
	declared := map[string]bool{declaredIDP: true}
	atLimit := func(size int) []byte {
		body := intentBody(t, from(declaredIDP, obj{"rawInformation": obj{"groups": []string{}, "note": ""}}))
		return []byte(strings.Replace(string(body), `"note":""`, `"note":"`+strings.Repeat("x", size-len(body))+`"`, 1))
	}
	tests := []struct {
		name   string
		body   []byte
		reason Reason
	}{
		{"at the size limit", atLimit(MaxIntentBytes), ""},
		{"over the size limit", atLimit(MaxIntentBytes + 1), ReasonOversized},
		{"not JSON", []byte("<html>"), ReasonUnreadable},
		{"empty", nil, ReasonUnreadable},
		{"a JSON array", []byte("[]"), ReasonUnreadable},
		{"null", []byte("null"), ReasonUnreadable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyIntent(tt.body, declared)
			if got.Reason != tt.reason || got.Authoritative != (tt.reason == "") {
				t.Errorf("got authoritative %v, reason %q; want reason %q", got.Authoritative, got.Reason, tt.reason)
			}
		})
	}
}

func TestAlwaysAssertedIDPsFromEnv(t *testing.T) {
	for value, want := range map[string][]string{
		"":                 {},
		" , ":              {},
		"idp-a":            {"idp-a"},
		" idp-a ,, idp-b ": {"idp-a", "idp-b"},
	} {
		t.Setenv("OIDC_GROUPS_ALWAYS_ASSERTED_IDPS", value)
		if got := slices.Sorted(maps.Keys(AlwaysAssertedIDPsFromEnv())); !slices.Equal(got, want) {
			t.Errorf("%q parses to %v, want %v", value, got, want)
		}
	}
}
