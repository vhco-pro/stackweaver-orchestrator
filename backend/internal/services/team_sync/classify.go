// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package team_sync

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
)

// MaxIntentBytes bounds the intent response ClassifyIntent decodes, because decoding cannot be
// interrupted. It leaves room for thousands of groups repeated in every source of the response.
// The auth proxy stops reading an intent response at this size.
const MaxIntentBytes = 1 << 20

// Reason says why an answer is not authoritative.
type Reason string

const (
	ReasonNoProvider Reason = "no_provider" // it names no identity provider
	ReasonOverage    Reason = "overage"     // the provider marked the group list as cut short
	ReasonUnreadable Reason = "unreadable"  // a part that could hold groups cannot be read
	ReasonMalformed  Reason = "malformed"   // the group claim is not a list of names
	ReasonMissing    Reason = "missing"     // it has no group claim, from a provider not declared to always send one
	ReasonOversized  Reason = "oversized"   // the intent response is larger than MaxIntentBytes
)

// Answer is what an identity provider said about a user's groups at one sign-in.
type Answer struct {
	// ProviderID is the Zitadel ID of the identity provider, empty when the answer names none.
	ProviderID string
	// Authoritative means Groups is the complete list, even when it is empty. Memberships may
	// change only on an authoritative answer.
	Authoritative bool
	Groups        []string
	// Reason is empty for an authoritative answer.
	Reason Reason
}

// AlwaysAssertedIDPsFromEnv returns the Zitadel identity provider IDs listed, comma-separated, in
// OIDC_GROUPS_ALWAYS_ASSERTED_IDPS. The operator declares that these providers send a group claim
// for every user who has a group, so a missing claim from one of them means no groups.
func AlwaysAssertedIDPsFromEnv() map[string]bool {
	ids := map[string]bool{}
	for id := range strings.SplitSeq(os.Getenv("OIDC_GROUPS_ALWAYS_ASSERTED_IDPS"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids[id] = true
		}
	}
	return ids
}

// ClassifyIntent reads the groups answer from body, Zitadel's response to retrieving an identity
// provider intent. alwaysAsserted holds the providers whose missing group claim means no groups.
func ClassifyIntent(body []byte, alwaysAsserted map[string]bool) Answer {
	if len(body) > MaxIntentBytes {
		return Answer{Reason: ReasonOversized}
	}
	intent, ok := decodeObject(body)
	if !ok {
		return Answer{Reason: ReasonUnreadable}
	}
	info, _ := intent["idpInformation"].(map[string]any)
	return classifyGroups(info, alwaysAsserted)
}

// classifyGroups classifies the idpInformation of an intent. A user can lose memberships on an
// authoritative answer, so anything doubtful anywhere in it makes the answer not authoritative.
func classifyGroups(info map[string]any, alwaysAsserted map[string]bool) Answer {
	providerID, _ := info["idpId"].(string)
	answer := Answer{ProviderID: providerID}
	if providerID == "" {
		answer.Reason = ReasonNoProvider
		return answer
	}

	sources, readable := claimSources(info)
	for _, claims := range sources {
		if signalsOverage(claims) {
			answer.Reason = ReasonOverage
			return answer
		}
	}
	if !readable {
		answer.Reason = ReasonUnreadable
		return answer
	}

	for _, claims := range sources {
		claim, present := groupClaim(claims)
		if !present {
			continue
		}
		groups, valid := groupNames(claim)
		if !valid {
			answer.Reason = ReasonMalformed
			return answer
		}
		answer.Authoritative, answer.Groups = true, groups
		return answer
	}

	if !alwaysAsserted[providerID] {
		answer.Reason = ReasonMissing
		return answer
	}
	answer.Authoritative, answer.Groups = true, []string{}
	return answer
}

// claimSources returns every set of claims in info, in the order that decides which group claim
// counts: the raw information, its nested User, the ID tokens, then the access tokens. readable is
// false when any of them is present but cannot be read. A missing or null part is only absent.
func claimSources(info map[string]any) (sources []map[string]any, readable bool) {
	readable = true
	object := func(parent map[string]any, key string) map[string]any {
		value := parent[key]
		if value == nil {
			return nil
		}
		m, ok := value.(map[string]any)
		if !ok {
			readable = false
		}
		return m
	}
	add := func(claims map[string]any) {
		if claims != nil {
			sources = append(sources, claims)
		}
	}

	raw := object(info, "rawInformation")
	add(raw)
	add(object(raw, "User"))

	containers := []map[string]any{object(info, "oauth"), object(info, "access")}
	for _, kind := range []struct {
		fields      []string
		mayBeOpaque bool
	}{
		{fields: []string{"idToken", "id_token"}},
		// OAuth lets an access token be any string, so one that is not a JWT says nothing.
		{fields: []string{"accessToken", "access_token"}, mayBeOpaque: true},
	} {
		for _, container := range containers {
			for _, field := range kind.fields {
				value := container[field]
				if value == nil || value == "" {
					continue
				}
				token, ok := value.(string)
				if ok && kind.mayBeOpaque && strings.Count(token, ".") != 2 {
					continue
				}
				claims, decoded := tokenClaims(token)
				if !decoded {
					readable = false
					continue
				}
				add(claims)
			}
		}
	}
	return sources, readable
}

// tokenClaims decodes a JWT's payload. It does not check the signature: Zitadel did when it
// accepted the token.
func tokenClaims(token string) (map[string]any, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	// Some providers pad the payload or use the standard alphabet.
	payload := strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(parts[1], "="))
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	return decodeObject(decoded)
}

// decodeObject decodes data when it is one JSON object. JSON null is not.
func decodeObject(data []byte) (map[string]any, bool) {
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		return nil, false
	}
	return object, true
}

// signalsOverage reports whether the provider says it left groups out, as Microsoft Entra ID does
// for a user in too many of them.
func signalsOverage(claims map[string]any) bool {
	if _, ok := claims["hasgroups"]; ok {
		return true
	}
	if _, ok := claims["_claim_sources"]; ok {
		return true
	}
	names, ok := claims["_claim_names"]
	if !ok || names == nil {
		return false
	}
	named, isObject := names.(map[string]any)
	_, groups := named["groups"]
	return groups || !isObject
}

// groupClaim returns the first claim in claims that lists groups. A claim that is present with a
// null value counts as present. Generic claims such as roles are not group claims.
func groupClaim(claims map[string]any) (value any, present bool) {
	for _, name := range []string{"groups", "cognito:groups"} {
		if value, present = claims[name]; present {
			return value, true
		}
	}
	// Keycloak nests its realm roles.
	access, present := claims["realm_access"]
	if !present {
		return nil, false
	}
	realm, isObject := access.(map[string]any)
	if !isObject {
		return nil, true
	}
	value, present = realm["roles"]
	return value, present
}

// groupNames returns the groups a claim lists: an array of non-empty strings, possibly empty, or
// one non-empty string.
func groupNames(claim any) ([]string, bool) {
	switch value := claim.(type) {
	case string:
		return []string{value}, value != ""
	case []any:
		groups := make([]string, 0, len(value))
		for _, member := range value {
			name, ok := member.(string)
			if !ok || name == "" {
				return nil, false
			}
			groups = append(groups, name)
		}
		return groups, true
	default:
		return nil, false
	}
}
