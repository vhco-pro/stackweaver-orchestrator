// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package objectstore

import (
	"context"
	"net/http"
	"os"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// SignInConfigError reports a setting that prevents Azure storage from opening.
// Its text names settings without revealing their values.
type SignInConfigError struct{ message string }

func (e *SignInConfigError) Error() string { return e.message }

// NonRetriable keeps the Azure SDK from repeating a request that a setting makes fail.
func (*SignInConfigError) NonRetriable() {}

// newWorkloadIdentity signs in with the federated token the AKS workload identity webhook mounts,
// and with nothing else. azidentity.DefaultAzureCredential would try whatever other credentials the
// environment holds, and could sign in as an identity nobody chose.
func newWorkloadIdentity(client *http.Client) (azcore.TokenCredential, error) {
	var missing []string
	for _, name := range []string{
		"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST",
	} {
		if os.Getenv(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return nil, &SignInConfigError{
			message: "set STORAGE_AZURE_ACCOUNT_KEY or supply the missing workload identity settings: " + strings.Join(missing, ", "),
		}
	}
	credential, err := azidentity.NewWorkloadIdentityCredential(&azidentity.WorkloadIdentityCredentialOptions{
		ClientOptions: azcore.ClientOptions{Transport: client},
	})
	if err != nil {
		return nil, &SignInConfigError{message: "check the Azure workload identity settings"}
	}
	return tokenFileCredential{credential, os.Getenv("AZURE_FEDERATED_TOKEN_FILE")}, nil
}

// tokenFileCredential tells a token file that cannot be read from an identity service that does not
// answer. azidentity reports both as a failure without a response and drops the file error.
type tokenFileCredential struct {
	azcore.TokenCredential
	file string
}

func (c tokenFileCredential) GetToken(ctx context.Context, options policy.TokenRequestOptions) (azcore.AccessToken, error) {
	token, err := c.TokenCredential.GetToken(ctx, options)
	if err != nil {
		if _, fileErr := os.ReadFile(c.file); fileErr != nil {
			return token, &SignInConfigError{message: "the file that AZURE_FEDERATED_TOKEN_FILE names cannot be read"}
		}
	}
	return token, err
}
