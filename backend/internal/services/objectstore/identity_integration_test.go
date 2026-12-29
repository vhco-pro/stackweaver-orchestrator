// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package objectstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/storage"
)

// azureIdentityVariables are the four the AKS workload identity webhook sets.
var azureIdentityVariables = []string{
	"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST",
}

// azureDecoys are settings of other sign-in methods and other tools. The API must use none of them.
var azureDecoys = map[string]string{
	"AZURE_CLIENT_SECRET":             "decoy-client-secret",
	"AZURE_CLIENT_CERTIFICATE_PATH":   "/decoy/certificate.pem",
	"AZURE_USERNAME":                  "decoy-user",
	"AZURE_PASSWORD":                  "decoy-password",
	"AZURE_STORAGE_KEY":               "ZGVjb3ktc3RvcmFnZS1rZXk=",
	"AZURE_STORAGE_CONNECTION_STRING": "AccountName=decoy;AccountKey=ZGVjb3ktc3RvcmFnZS1rZXk=",
}

const federatedAudience = "api://AzureADTokenExchange"

func TestAzureWorkloadIdentity(t *testing.T) {
	identity := newAzureIdentity(t)
	identity.setEnv(t, identity.token(t, federatedAudience, identity.subject))
	var signatures atomic.Int32
	log := captureAzureLog(t)
	client := identity.client(t, "", azureRoundTrip(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.Header.Get("Authorization"), "SharedKey") {
			signatures.Add(1)
		}
		return identity.transport.RoundTrip(req)
	}))

	want := []byte("written with a federated token")
	if err := client.Put(t.Context(), "identity/object", want); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if got, err := client.Get(t.Context(), "identity/object"); err != nil || !bytes.Equal(got, want) {
		t.Errorf("Get = %q, %v, want %q", got, err, want)
	}
	if objects, err := client.List(t.Context(), "identity/"); err != nil || len(objects) != 1 {
		t.Errorf("List = %d objects, %v, want 1", len(objects), err)
	}
	if n := signatures.Load(); n != 0 {
		t.Errorf("%d requests were signed with an account key, want 0", n)
	}
	exchanges := identity.exchanges(t)
	if len(exchanges) == 0 {
		t.Error("the identity stub recorded no federated grant")
	}
	for _, e := range exchanges {
		if e.Provider != "azure" || !e.Accepted {
			t.Errorf("exchange = %+v, want an accepted azure grant", e)
		}
	}
	expectAzureLog(t, log, "workload identity", identity)
}

func TestAzureWorkloadIdentityRefused(t *testing.T) {
	for _, tc := range []struct {
		name, audience, subjectSuffix string
	}{
		{name: "wrong subject", audience: federatedAudience, subjectSuffix: "other"},
		{name: "wrong audience", audience: "sts.amazonaws.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := newAzureIdentity(t)
			subject := identity.subject
			if tc.subjectSuffix != "" {
				subject = "system:serviceaccount:" + tc.subjectSuffix + ":" + identity.name
			}
			token := identity.token(t, tc.audience, subject)
			identity.setEnv(t, token)
			log := captureAzureLog(t)
			client := identity.client(t, "", identity.transport)

			_, err := client.Get(t.Context(), "identity/object")
			if err == nil || errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("Get error = %v, want a refused sign-in", err)
			}
			if !strings.Contains(err.Error(), "invalid_client") {
				t.Errorf("Get error = %v, want the refusal of the token endpoint", err)
			}
			if strings.Contains(err.Error(), token) || strings.Contains(log.String(), token) {
				t.Error("the error or the log holds the ServiceAccount token")
			}
			var refused int
			for _, e := range identity.exchanges(t) {
				if e.Accepted {
					t.Errorf("exchange %+v was accepted", e)
				}
				refused++
			}
			if refused == 0 {
				t.Error("the identity stub recorded no refusal")
			}
		})
	}
}

// TestAzureTokenFileUnreadable: the answer names the setting, not the connection, and not the path.
func TestAzureTokenFileUnreadable(t *testing.T) {
	identity := newAzureIdentity(t)
	identity.setEnv(t, "")
	missing := filepath.Join(t.TempDir(), "absent-token")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", missing)

	_, err := identity.client(t, "", identity.transport).Get(t.Context(), "identity/object")
	var config *SignInConfigError
	if !errors.As(err, &config) || !strings.Contains(err.Error(), "AZURE_FEDERATED_TOKEN_FILE") {
		t.Fatalf("Get error = %v, want a sign-in error that names AZURE_FEDERATED_TOKEN_FILE", err)
	}
	if strings.Contains(err.Error(), missing) {
		t.Errorf("Get error = %v, holds the path of the token file", err)
	}
}

// TestAzureAccountKeySignIn checks that a key needs none of the four variables, and wins over them.
func TestAzureAccountKeySignIn(t *testing.T) {
	for _, withIdentity := range []bool{false, true} {
		name := "key only"
		if withIdentity {
			name = "key and workload identity"
		}
		t.Run(name, func(t *testing.T) {
			identity := newAzureIdentity(t)
			identity.setEnv(t, identity.token(t, federatedAudience, identity.subject))
			if !withIdentity {
				for _, name := range azureIdentityVariables {
					unsetEnv(t, name)
				}
			}
			log := captureAzureLog(t)
			client := identity.client(t, identity.key, identity.transport)
			if err := client.Put(t.Context(), "key/object", []byte("x")); err != nil {
				t.Errorf("Put: %v", err)
			}
			if n := len(identity.exchanges(t)); n != 0 {
				t.Errorf("the client asked for %d tokens although it has a key", n)
			}
			expectAzureLog(t, log, "account key", identity)
		})
	}
}

func TestAzureSignInNamesWhatIsMissing(t *testing.T) {
	values := map[string]string{
		"AZURE_CLIENT_ID":            uuid.NewString(),
		"AZURE_TENANT_ID":            uuid.NewString(),
		"AZURE_FEDERATED_TOKEN_FILE": filepath.Join(t.TempDir(), "token"),
		"AZURE_AUTHORITY_HOST":       "https://login.example.com/",
	}
	for _, missing := range append([]string{"all"}, azureIdentityVariables...) {
		t.Run(missing, func(t *testing.T) {
			for name, value := range azureDecoys {
				t.Setenv(name, value)
			}
			for name, value := range values {
				t.Setenv(name, value)
				if missing == "all" || missing == name {
					unsetEnv(t, name)
				}
			}
			_, err := Open(t.Context(), Config{
				Backend: "azure", AzureAccount: "account", AzureEndpoint: "https://blob.example.com", AzureContainer: "container",
			})
			if err == nil {
				t.Fatal("storage opened without a complete sign-in")
			}
			if !strings.Contains(err.Error(), "STORAGE_AZURE_ACCOUNT_KEY") {
				t.Errorf("error = %v, want it to name STORAGE_AZURE_ACCOUNT_KEY", err)
			}
			for _, name := range azureIdentityVariables {
				if want := missing == "all" || missing == name; strings.Contains(err.Error(), name) != want {
					t.Errorf("error = %v, names %s = %t, want %t", err, name, !want, want)
				}
			}
		})
	}
}

// azureIdentity is a federated credential of its own at the identity stub, and a container.
type azureIdentity struct {
	*azureFixture
	name, subject, tenant, clientID string
	assertion                       string // the ServiceAccount token setEnv wrote
	stub                            *url.URL
	signer                          *rsa.PrivateKey
}

func newAzureIdentity(t *testing.T) *azureIdentity {
	t.Helper()
	stub, err := url.Parse(azureTestEnv(t, "AZURE_TEST_IDENTITY_URL"))
	if err != nil {
		t.Fatalf("parsing the identity stub's address: %v", err)
	}
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating the token signing key: %v", err)
	}
	name := uuid.NewString()
	identity := &azureIdentity{
		azureFixture: newAzuriteFixture(t),
		name:         name,
		subject:      "system:serviceaccount:stackweaver:" + name,
		tenant:       uuid.NewString(),
		clientID:     uuid.NewString(),
		stub:         stub,
		signer:       signer,
	}
	// The sign-in library asks this host about an authority it does not know.
	dialer := &net.Dialer{}
	identity.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "login.microsoftonline.com:443" {
			address = stub.Host
		}
		return dialer.DialContext(ctx, network, address)
	}
	identity.transport.TLSClientConfig.ServerName = stub.Hostname()

	trust, err := json.Marshal(map[string]any{
		"issuer":          identity.issuer(),
		"subject_prefix":  identity.subject,
		"azure_tenant_id": identity.tenant,
		"azure_client_id": identity.clientID,
		"jwks": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: signer.Public(), KeyID: name, Algorithm: string(jose.RS256), Use: "sig",
		}}},
	})
	if err != nil {
		t.Fatalf("encoding the trust: %v", err)
	}
	identity.admin(t, http.MethodPut, "/admin/trusts/"+name, trust)
	t.Cleanup(func() { identity.admin(t, http.MethodDelete, "/admin/trusts/"+name, nil) })
	return identity
}

func (i *azureIdentity) issuer() string { return "https://" + i.name + ".test/" }

func (i *azureIdentity) token(t *testing.T, audience, subject string) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: i.signer, KeyID: i.name}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		t.Fatalf("creating the token signer: %v", err)
	}
	now := time.Now()
	signed, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:    i.issuer(),
		Subject:   subject,
		Audience:  jwt.Audience{audience},
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		Expiry:    jwt.NewNumericDate(now.Add(time.Hour)),
	}).Serialize()
	if err != nil {
		t.Fatalf("signing the ServiceAccount token: %v", err)
	}
	return signed
}

// setEnv sets the four variables of the webhook and the decoys.
func (i *azureIdentity) setEnv(t *testing.T, token string) {
	t.Helper()
	i.assertion = token
	file := filepath.Join(t.TempDir(), "azure-identity-token")
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		t.Fatalf("writing the ServiceAccount token: %v", err)
	}
	t.Setenv("AZURE_CLIENT_ID", i.clientID)
	t.Setenv("AZURE_TENANT_ID", i.tenant)
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", file)
	t.Setenv("AZURE_AUTHORITY_HOST", i.stub.String()+"/")
	for name, value := range azureDecoys {
		t.Setenv(name, value)
	}
}

func (i *azureIdentity) client(t *testing.T, key string, transport http.RoundTripper) *azureClient {
	t.Helper()
	client, err := newAzureClient(i.endpoint, i.account, key, i.azureFixture.name, azureOptions{
		transport: &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatalf("opening Azure storage: %v", err)
	}
	return client
}

type azureExchange struct {
	Provider, Reason, Subject string
	Accepted                  bool
}

// exchanges returns what the stub logged for this test. A token with the wrong subject belongs to
// no trust, so the unique name in the subject selects the entries.
func (i *azureIdentity) exchanges(t *testing.T) []azureExchange {
	t.Helper()
	var all, own []azureExchange
	if err := json.Unmarshal(i.admin(t, http.MethodGet, "/admin/exchanges", nil), &all); err != nil {
		t.Fatalf("decoding the exchange log: %v", err)
	}
	for _, e := range all {
		if strings.HasSuffix(e.Subject, ":"+i.name) {
			own = append(own, e)
		}
	}
	return own
}

func (i *azureIdentity) admin(t *testing.T, method, path string, body []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, i.stub.String()+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("building the identity stub request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+azureTestEnv(t, "AZURE_TEST_IDENTITY_ADMIN_TOKEN"))
	res, err := (&http.Client{Transport: i.transport}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	answer, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode >= http.StatusBadRequest {
		t.Fatalf("%s %s = HTTP %d %q, %v", method, path, res.StatusCode, answer, err)
	}
	return answer
}

func captureAzureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var log bytes.Buffer
	logger.InitWithOptions(logger.Options{Output: &log})
	t.Cleanup(func() { logger.Init("") })
	return &log
}

// expectAzureLog checks that one line names the method, the account and the container, and that the
// log holds no credential.
func expectAzureLog(t *testing.T, log *bytes.Buffer, method string, identity *azureIdentity) {
	t.Helper()
	var named int
	for line := range strings.Lines(log.String()) {
		if strings.Contains(line, method) && strings.Contains(line, identity.account) &&
			strings.Contains(line, identity.azureFixture.name) {
			named++
		}
	}
	if named != 1 {
		t.Errorf("%d log lines name %q with the account and the container, want 1", named, method)
	}
	for _, secret := range []string{identity.key, identity.assertion} {
		if strings.Contains(log.String(), secret) {
			t.Error("the log holds a key or a token")
		}
	}
}

// unsetEnv removes a variable for the running test only.
func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatalf("removing %s: %v", name, err)
	}
}
