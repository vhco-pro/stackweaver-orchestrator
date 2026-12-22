// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// loginCodeKeyLabel is the HKDF label of the key stored authorization codes are signed with.
const loginCodeKeyLabel = "stackweaver-terraform-login-code-v1"

var errLoginCodeInvalid = errors.New("the stored authorization code is not one this deployment issued")

// storedAuthCode is what the API keeps under oauth:authcode:<code> between the two halves of
// `terraform login`. It names the code it is stored under and its own expiry, so a signed entry is
// good for that code and that minute only.
type storedAuthCode struct {
	Code          string `json:"code"`
	UserID        string `json:"user_id"`
	CodeChallenge string `json:"code_challenge"`
	RedirectURI   string `json:"redirect_uri"`
	ClientID      string `json:"client_id"`
	ExpiresAt     int64  `json:"expires_at"`
}

// loginCodeKey derives the signing key from the install's ENCRYPTION_KEY, which every API replica
// shares, so any replica can exchange a code another one issued. Without a key, or with the
// all-zero key DEV_INSECURE_KEY=1 hands out, the process draws its own, so that development setup
// needs a single API replica for `terraform login`.
func loginCodeKey(encryptionKey []byte) []byte {
	if len(encryptionKey) == 0 || allZero(encryptionKey) {
		return randomProxyKey()
	}
	return deriveProxyKey(encryptionKey, loginCodeKeyLabel)
}

// sealLoginCode encodes entry with a signature over all of it: base64(json) "." signature.
func sealLoginCode(key []byte, entry storedAuthCode) (string, error) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("encoding the authorization code: %w", err)
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	return body + "." + signLoginCode(key, body), nil
}

// openLoginCode returns the entry sealLoginCode stored under code. Redis holds the entry but is
// not trusted with it: the entry names the user a token is created for, so one that is unsigned,
// altered, stored under another code or past its expiry is refused.
func openLoginCode(key []byte, code, sealed string, now time.Time) (storedAuthCode, error) {
	body, sig, ok := cutLast(sealed, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(signLoginCode(key, body))) {
		return storedAuthCode{}, errLoginCodeInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return storedAuthCode{}, errLoginCodeInvalid
	}
	var entry storedAuthCode
	if err := json.Unmarshal(raw, &entry); err != nil {
		return storedAuthCode{}, errLoginCodeInvalid
	}
	if entry.Code != code || now.Unix() >= entry.ExpiresAt {
		return storedAuthCode{}, errLoginCodeInvalid
	}
	return entry, nil
}

func signLoginCode(key []byte, body string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
