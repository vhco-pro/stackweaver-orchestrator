// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tlstest

import (
	"path/filepath"
	"regexp"
	"testing"
)

// CertFailure is the certificate-failure pattern of the platform TLS kind proof: every refused
// server certificate must produce an error it matches.
var CertFailure = regexp.MustCompile(`x509: |tls: failed to verify certificate|certificate is not valid|certificate signed by unknown authority|certificate verify failed|does not match host name`)

// RedisVariables is every Redis variable the processes read.
var RedisVariables = []string{
	"REDIS_HOST", "REDIS_PORT", "REDIS_PASSWORD", "REDIS_DB", "REDIS_USERNAME", "REDIS_TLS",
	"REDIS_TLS_PASSWORD", "REDIS_TLS_CA_FILE", "REDIS_TLS_SERVER_NAME", "REDIS_TLS_CERT_FILE",
	"REDIS_TLS_KEY_FILE", "REDIS_STARTUP_WAIT",
}

// RedisCase is one Redis setting a process must refuse at startup. Variable is the name its error
// must carry; Secret is a marker in the rejected value the error must not carry.
type RedisCase struct {
	Name     string
	Env      map[string]string
	Variable string
	Secret   string
}

// RedisConfigCases are the syntax, combination and file cases the API and the orchestrator refuse
// before they contact the database. Every rejected value carries the marker SECRET.
func RedisConfigCases(t testing.TB) []RedisCase {
	t.Helper()
	ca := NewCA(t, "redis-ca")
	other := NewCA(t, "other-ca")
	dir := filepath.Join(t.TempDir(), "SECRET-path")
	good := ca.Client(t, "stackweaver")
	certFile := WriteFile(t, dir, "tls.crt", good.CertPEM)
	keyFile := WriteFile(t, dir, "tls.key", good.KeyPEM)
	junk := WriteFile(t, dir, "junk.pem", []byte("SECRET-content\n"))
	wrongKey := WriteFile(t, dir, "wrong.key", other.Client(t, "x").KeyPEM)
	missing := filepath.Join(dir, "missing.pem")
	tlsOn := func(kv ...string) map[string]string {
		m := map[string]string{"REDIS_TLS": "true"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	return []RedisCase{
		{"tls_not_boolean", map[string]string{"REDIS_TLS": "SECRET-yes"}, "REDIS_TLS", "SECRET"},
		{"plain_password_with_tls", tlsOn("REDIS_PASSWORD", "SECRET-pw"), "REDIS_PASSWORD", "SECRET"},
		{"tls_password_without_tls", map[string]string{"REDIS_TLS": "false", "REDIS_TLS_PASSWORD": "SECRET-pw"}, "REDIS_TLS_PASSWORD", "SECRET"},
		{"ca_file_without_tls", map[string]string{"REDIS_TLS_CA_FILE": missing}, "REDIS_TLS_CA_FILE", "SECRET"},
		{"server_name_without_tls", map[string]string{"REDIS_TLS_SERVER_NAME": "SECRET-name"}, "REDIS_TLS_SERVER_NAME", "SECRET"},
		{"cert_without_tls", map[string]string{"REDIS_TLS_CERT_FILE": certFile, "REDIS_TLS_KEY_FILE": keyFile}, "REDIS_TLS_CERT_FILE", "SECRET"},
		{"user_without_password", map[string]string{"REDIS_USERNAME": "SECRET-user"}, "REDIS_USERNAME", "SECRET"},
		{"user_without_tls_password", tlsOn("REDIS_USERNAME", "SECRET-user"), "REDIS_USERNAME", "SECRET"},
		{"lone_cert", tlsOn("REDIS_TLS_CERT_FILE", certFile), "REDIS_TLS_KEY_FILE", "SECRET"},
		{"lone_key", tlsOn("REDIS_TLS_KEY_FILE", keyFile), "REDIS_TLS_CERT_FILE", "SECRET"},
		{"ca_unreadable", tlsOn("REDIS_TLS_CA_FILE", missing), "REDIS_TLS_CA_FILE", "SECRET"},
		{"ca_no_certificate", tlsOn("REDIS_TLS_CA_FILE", junk), "REDIS_TLS_CA_FILE", "SECRET"},
		{"cert_unreadable", tlsOn("REDIS_TLS_CERT_FILE", missing, "REDIS_TLS_KEY_FILE", keyFile), "REDIS_TLS_CERT_FILE", "SECRET"},
		{"cert_no_certificate", tlsOn("REDIS_TLS_CERT_FILE", junk, "REDIS_TLS_KEY_FILE", keyFile), "REDIS_TLS_CERT_FILE", "SECRET"},
		{"key_does_not_match", tlsOn("REDIS_TLS_CERT_FILE", certFile, "REDIS_TLS_KEY_FILE", wrongKey), "REDIS_TLS_KEY_FILE", "SECRET"},
	}
}
