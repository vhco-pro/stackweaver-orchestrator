// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/ansible/jobnames"
)

// machineCredentialArtifact is what a job is served of its machine credential. decrypt opens an
// optional secret, and answers empty for one it cannot open. The error's sentence is for the job's
// owner; with one, nothing of the credential may be served.
//
// The key and its passphrase are opened together: a job that got the key without its passphrase, or
// neither, would fail inside ssh or connect with the credential's password instead. The settings are
// checked although a write checks them too, because rows from before that check hold any text, and
// they end up in a command on the managed host.
func (h *RunnerAgentHandler) machineCredentialArtifact(cred *models.AnsibleCredential, open func(field, sealed string) (string, error)) (*CredentialArtifact, error) {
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
		BecomeUser:     settings.BecomeUser,
		BecomeMethod:   settings.BecomeMethod,
		Port:           settings.Port,
		SSHCertificate: cred.SSHCertificate,
	}
	for _, secret := range []struct {
		field, sealed string
		opened        *string
	}{
		{"SSH key", cred.SSHPrivateKey, &artifact.SSHKey},
		{"SSH key passphrase", cred.SSHPassphrase, &artifact.SSHKeyPassphrase},
		{"password", cred.Password, &artifact.Password},
		{"become password", cred.BecomePassword, &artifact.BecomePassword},
	} {
		opened, err := open(secret.field, secret.sealed)
		if err != nil {
			return nil, err
		}
		*secret.opened = opened
	}
	return artifact, nil
}

// openBuiltInCredentials puts what a job's credentials of the built-in types hold into its artifacts. The
// error is why the job cannot run, and holds no value.
func (h *RunnerAgentHandler) openBuiltInCredentials(response *JobArtifactsResponse, credentials []models.AnsibleCredential) error {
	if len(credentials) > 0 && response.EnvironmentVars == nil {
		response.EnvironmentVars = map[string]string{}
	}
	azureCredentials := 0
	for i := range credentials {
		cred := &credentials[i]
		// A value that cannot be decrypted fails the job before it starts.
		open := func(field, sealed string) (string, error) {
			return ansible.OpenCredentialSecret(cred, field, sealed, h.openSecret)
		}
		switch cred.Type {
		case models.CredentialTypeSSH, models.CredentialTypeMachineSSH:
			credArtifact, err := h.machineCredentialArtifact(cred, open)
			if err != nil {
				return err
			}
			response.Credential = credArtifact
		case models.CredentialTypeVault:
			pw, err := open("vault password", cred.VaultPassword)
			if err != nil {
				return err
			}
			if pw != "" {
				response.Vaults = append(response.Vaults, VaultArtifact{Password: pw, VaultID: cred.VaultID})
			}
		case models.CredentialTypeAWSAccessKey:
			// A direct launch accepts several AWS credentials. The last one counts whole, so its key is
			// never used with the session token of another.
			for _, name := range append([]string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, jobnames.AWSSessionToken...) {
				delete(response.EnvironmentVars, name)
			}
			keyID, err := open("access key ID", cred.AWSAccessKeyID)
			if err != nil {
				return err
			}
			secretKey, err := open("secret access key", cred.AWSSecretAccessKey)
			if err != nil {
				return err
			}
			if keyID != "" {
				response.EnvironmentVars["AWS_ACCESS_KEY_ID"] = keyID
			}
			if secretKey != "" {
				response.EnvironmentVars["AWS_SECRET_ACCESS_KEY"] = secretKey
			}
			token, err := open("session token", cred.AWSSessionToken)
			if err != nil {
				return err
			}
			if token != "" {
				for _, name := range jobnames.AWSSessionToken {
					response.EnvironmentVars[name] = token
				}
			}
		case models.CredentialTypeAzure:
			azureCredentials++
			// A direct launch accepts several Azure credentials. The last one counts whole, so
			// its service principal never runs in the subscription of another.
			for _, name := range []string{
				"AZURE_TENANT_ID", "AZURE_TENANT", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_SECRET",
				"AZURE_SUBSCRIPTION_ID", "ARM_SUBSCRIPTION_ID", "AZURE_CLOUD_ENVIRONMENT",
			} {
				delete(response.EnvironmentVars, name)
			}
			if cred.AzureTenantID != "" {
				response.EnvironmentVars["AZURE_TENANT_ID"] = cred.AzureTenantID
				response.EnvironmentVars["AZURE_TENANT"] = cred.AzureTenantID
			}
			if cred.AzureClientID != "" {
				response.EnvironmentVars["AZURE_CLIENT_ID"] = cred.AzureClientID
			}
			v, err := open("client secret", cred.AzureClientSecret)
			if err != nil {
				return err
			}
			if v != "" {
				response.EnvironmentVars["AZURE_CLIENT_SECRET"] = v
				response.EnvironmentVars["AZURE_SECRET"] = v
			}
			// azure.azcollection drops an environment credential without a subscription for
			// a module that needs one (#928); ARM_ is the name OpenTofu's azurerm reads.
			if cred.AzureSubscriptionID != "" {
				response.EnvironmentVars["AZURE_SUBSCRIPTION_ID"] = cred.AzureSubscriptionID
				response.EnvironmentVars["ARM_SUBSCRIPTION_ID"] = cred.AzureSubscriptionID
			}
			if cred.AzureCloudEnvironment != "" {
				response.EnvironmentVars["AZURE_CLOUD_ENVIRONMENT"] = cred.AzureCloudEnvironment
			}
		case models.CredentialTypeGCP:
			v, err := open("service account", cred.GCPServiceAccount)
			if err != nil {
				return err
			}
			if v != "" {
				response.GCPServiceAccount = v
			}
		case models.CredentialTypeVMware:
			if cred.Username != "" {
				response.EnvironmentVars["VMWARE_USER"] = cred.Username
			}
			v, err := open("password", cred.Password)
			if err != nil {
				return err
			}
			if v != "" {
				response.EnvironmentVars["VMWARE_PASSWORD"] = v
			}
		case models.CredentialTypeRegistry:
			// Never served to a job: only the launcher pulls a run image with it (#933, D6).
		case models.CredentialTypeCustom:
			// customCredentials opens these, once every variable of the job is known.
		}
	}
	// Without a client ID the job would fall back to the organization's Azure identity, or its
	// machine's, in a subscription that none of the attached credentials named.
	if azureCredentials > 1 && response.EnvironmentVars["AZURE_CLIENT_ID"] == "" {
		return errors.New("the job has several Azure credentials, and the one it would use has no client ID: attach only the Azure credential you intend to use, and make sure it has a client ID")
	}
	return nil
}
