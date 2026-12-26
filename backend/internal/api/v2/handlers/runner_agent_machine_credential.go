// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// machineCredentialArtifact is what a job is served of its machine credential. decrypt opens an
// optional secret, and answers empty for one it cannot open. The error's sentence is for the job's
// owner; with one, nothing of the credential may be served.
//
// The key and its passphrase are opened together: a job that got the key without its passphrase, or
// neither, would fail inside ssh or connect with the credential's password instead. The settings are
// checked although a write checks them too, because rows from before that check hold any text, and
// they end up in a command on the managed host.
func (h *RunnerAgentHandler) machineCredentialArtifact(cred *models.AnsibleCredential, decrypt func(string) string) (*CredentialArtifact, error) {
	settings := ansible.ConnectionSettings{BecomeUser: cred.SSHBecomeUser, BecomeMethod: cred.BecomeMethod, Port: cred.SSHPort}
	var refusal *ansible.CredentialAttributeError
	if err := ansible.ValidateConnectionSettings(settings); errors.As(err, &refusal) {
		return nil, fmt.Errorf("The credential's %s is not valid: %s", refusal.Attribute, refusal.Detail) //nolint:staticcheck // ST1005: a sentence for the job's owner
	} else if err != nil {
		return nil, err
	}
	artifact := &CredentialArtifact{
		Type:           string(cred.Type),
		Username:       cred.Username,
		Password:       decrypt(cred.Password),
		BecomePassword: decrypt(cred.BecomePassword),
		BecomeUser:     settings.BecomeUser,
		BecomeMethod:   settings.BecomeMethod,
		Port:           settings.Port,
	}
	for _, secret := range []struct {
		sealed string
		opened *string
	}{
		{cred.SSHPrivateKey, &artifact.SSHKey},
		{cred.SSHPassphrase, &artifact.SSHKeyPassphrase},
	} {
		if secret.sealed == "" {
			continue
		}
		opened, err := h.cryptoService.Decrypt(secret.sealed)
		if err != nil {
			logger.Errorf("Decrypting the SSH key of credential %s: %v", cred.ID, err)
			return nil, errors.New("The credential's SSH key or its passphrase cannot be decrypted. Add the key and its passphrase to the credential again.") //nolint:staticcheck // ST1005: a sentence for the job's owner
		}
		*secret.opened = opened
	}
	return artifact, nil
}
