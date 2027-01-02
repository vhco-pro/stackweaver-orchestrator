// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// A job gets the certificate of its machine credential's key beside the key.
func TestMachineCredentialArtifact_SSHCertificate(t *testing.T) {
	open := func(_, sealed string) (string, error) { return sealed, nil }
	for _, certificate := range []string{"ssh-ed25519-cert-v01@openssh.com AAAA", ""} {
		artifact, err := (&RunnerAgentHandler{}).machineCredentialArtifact(&models.AnsibleCredential{
			Type: models.CredentialTypeSSH, SSHPrivateKey: "key", SSHCertificate: certificate,
		}, open)
		if err != nil {
			t.Fatal(err)
		}
		if artifact.SSHKey != "key" || artifact.SSHCertificate != certificate {
			t.Errorf("artifact = key %q with certificate %q, want the key with %q", artifact.SSHKey, artifact.SSHCertificate, certificate)
		}
	}
}
