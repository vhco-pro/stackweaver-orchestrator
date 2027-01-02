// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"crypto/hkdf"
	cryptorand "crypto/rand"
	"crypto/sha256"

	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"github.com/michielvha/stackweaver/core/crypto"
)

// HKDF labels for the keys the auth proxy derives from ENCRYPTION_KEY. Each use has its own
// label, so no derived key equals another or ENCRYPTION_KEY itself.
const (
	decoyKeyLabel         = "stackweaver-auth-proxy-decoy-ids-v1"
	sessionCookieKeyLabel = "stackweaver-auth-proxy-session-cookie-v1"
	// sessionCookieSealLabel derives the encryption key of the sign-in cookie from the cookie key.
	sessionCookieSealLabel = "stackweaver-auth-proxy-session-cookie-seal-v1"
)

// deriveSigningKeys domain-separates token keys. In local development the
// all-zero installation key uses an ephemeral signing key instead.
func deriveSigningKeys(keys crypto.SigningKeys, label string, developmentKey []byte) crypto.SigningKeys {
	if keys == nil {
		return crypto.FixedSigningKey(developmentKey)
	}
	return func() ([]byte, []byte) {
		active, previous := keys()
		if len(active) == 0 {
			return nil, nil
		}
		if allZero(active) {
			active = developmentKey
		} else {
			active = deriveProxyKey(active, label)
		}
		if len(previous) == 0 || allZero(previous) {
			return active, nil
		}
		return active, deriveProxyKey(previous, label)
	}
}

// proxySecrets returns the decoy-id key and the session-cookie key.
//
// The decoy-id key comes from STACKWEAVER_DECOY_SECRET or ENCRYPTION_KEY. The cookie
// key returned here is for callers without a signing record. An all-zero
// development key uses random local keys.
func proxySecrets(config AuthProxyConfig) (decoy, cookie []byte) {
	if len(config.DecoySecret) > 0 {
		return config.DecoySecret, config.DecoySecret
	}
	if len(config.EncryptionKey) > 0 && !allZero(config.EncryptionKey) {
		return deriveProxyKey(config.EncryptionKey, decoyKeyLabel), deriveProxyKey(config.EncryptionKey, sessionCookieKeyLabel)
	}
	return randomProxyKey(), randomProxyKey()
}

// decoyKey is the key the decoy IDs are derived from now. A configured secret stays for the life of
// the process, the stored one follows a reset.
func (p *AuthProxy) decoyKey() []byte {
	if len(p.config.DecoySecret) == 0 && p.config.StoredDecoySecret != nil {
		if stored := p.config.StoredDecoySecret(); len(stored) > 0 {
			return stored
		}
	}
	return p.decoySecret
}

func deriveProxyKey(encryptionKey []byte, label string) []byte {
	key, err := hkdf.Key(sha256.New, encryptionKey, nil, label, 32)
	if err != nil {
		// hkdf.Key fails only for an output longer than 255 hash blocks; 32 bytes cannot.
		panic(failure.Wrap("auth proxy: deriving a key", err))
	}
	return key
}

func randomProxyKey() []byte {
	key := make([]byte, 32)
	if _, err := cryptorand.Read(key); err != nil {
		panic(failure.Wrap("auth proxy: generating a random key", err))
	}
	return key
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
