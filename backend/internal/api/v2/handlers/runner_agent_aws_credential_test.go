// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"maps"
	"testing"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
)

// A job gets the variables AWX gives it for an Amazon Web Services credential. A direct launch accepts
// several, and the session token of one never travels with the key of another.
func TestOpenBuiltInCredentials_AWS(t *testing.T) {
	keyring, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	aws := func(key, secret, token string) models.AnsibleCredential {
		credential := models.AnsibleCredential{Type: models.CredentialTypeAWSAccessKey}
		for column, value := range map[*string]string{
			&credential.AWSAccessKeyID: key, &credential.AWSSecretAccessKey: secret, &credential.AWSSessionToken: token,
		} {
			if value == "" {
				continue
			}
			if *column, err = keyring.Encrypt(value); err != nil {
				t.Fatal(err)
			}
		}
		return credential
	}
	temporary, permanent := aws("ASIA", "secret-1", "token-1"), aws("AKIA", "secret-2", "")
	withToken := map[string]string{
		"AWS_ACCESS_KEY_ID": "ASIA", "AWS_SECRET_ACCESS_KEY": "secret-1", "AWS_SESSION_TOKEN": "token-1", "AWS_SECURITY_TOKEN": "token-1",
	}
	for _, tt := range []struct {
		name        string
		credentials []models.AnsibleCredential
		want        map[string]string
	}{
		{"a temporary key", []models.AnsibleCredential{temporary}, withToken},
		{"a permanent key", []models.AnsibleCredential{permanent}, map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "secret-2"}},
		{"a permanent key after a temporary one", []models.AnsibleCredential{temporary, permanent}, map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "secret-2"}},
		{"a temporary key after a permanent one", []models.AnsibleCredential{permanent, temporary}, withToken},
	} {
		t.Run(tt.name, func(t *testing.T) {
			response := &JobArtifactsResponse{}
			if err := (&RunnerAgentHandler{cryptoService: keyring}).openBuiltInCredentials(response, tt.credentials); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(response.EnvironmentVars, tt.want) {
				t.Errorf("the job gets %v, want %v", response.EnvironmentVars, tt.want)
			}
		})
	}
}
