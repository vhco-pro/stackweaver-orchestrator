// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package objectstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestAzureStorageSuite(t *testing.T) {
	t.Run("Azurite", func(t *testing.T) {
		runAzureStorageSuite(t, azureTestEnv(t, "AZURE_TEST_BLOB_ENDPOINT"), nil)
	})
	if endpoint := os.Getenv("AZURE_TEST_FLOCI_ENDPOINT"); endpoint != "" {
		t.Run("floci-az", func(t *testing.T) {
			// Azurite and the local server of the bare 404 test prove every operation. floci-az 0.20.0
			// answers only writes correctly.
			const (
				read  = "floci-az reports a missing object when reading in a missing container"
				empty = "floci-az answers for a missing container as if it were empty"
			)
			runAzureStorageSuite(t, endpoint, map[string]string{
				"Get": read, "GetStream": read, "Stat": read,
				"Delete": empty, "List": empty, "ListPages": empty, "Ping": empty,
			})
		})
		return
	}
	if reason := os.Getenv("AZURE_TEST_FLOCI_ABSENT"); reason != "" {
		t.Logf("floci-az is absent: %s", reason)
		return
	}
	t.Fatal("AZURE_TEST_FLOCI_ENDPOINT or AZURE_TEST_FLOCI_ABSENT is required. Run with scripts/azure-storage-emulators.sh.")
}

func runAzureStorageSuite(t *testing.T, endpoint string, skipMissingContainer map[string]string) {
	t.Helper()
	t.Run("storage contract", func(t *testing.T) {
		fixture := newAzureFixture(t, endpoint)
		client := fixture.client(t, fixture.transport, 0)
		const pageSize = 3
		var listings atomic.Int32
		countListings := azureRoundTrip(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodGet && req.URL.Query().Get("comp") == "list" {
				listings.Add(1)
			}
			return fixture.transport.RoundTrip(req)
		})
		storagetest.Run(t, client, storagetest.Paged{
			Client:   fixture.client(t, countListings, pageSize),
			Size:     pageSize,
			Requests: func() int { return int(listings.Load()) },
		})
	})
	t.Run("deleted container", func(t *testing.T) {
		fixture := newAzureFixture(t, endpoint)
		var notFound atomic.Int32
		countNotFound := azureRoundTrip(func(req *http.Request) (*http.Response, error) {
			res, err := fixture.transport.RoundTrip(req)
			if err == nil && res.StatusCode == http.StatusNotFound {
				notFound.Add(1)
			}
			return res, err
		})
		client := fixture.client(t, countNotFound, 0)
		if err := fixture.deleteContainer(t.Context()); err != nil {
			t.Fatalf("deleting test container %q: %v", fixture.name, err)
		}
		storagetest.RunMissingContainer(t, client, func() int { return int(notFound.Load()) }, skipMissingContainer)
	})
}

// Azure keeps an overwrite's condition on the one request that stores the blob, so the key
// re-encryption rewrites objects while the installation runs.
func TestAzureConditionalOverwrite(t *testing.T) {
	fixture := newAzuriteFixture(t)
	client := fixture.client(t, fixture.transport, 0)
	other := fixture.client(t, fixture.transport, 0)
	ctx := t.Context()
	if err := storage.ProbeConditionalPut(ctx, client); err != nil {
		t.Fatalf("the probe of conditional overwrites on Azure: %v", err)
	}
	// An object larger than the SDK's single-request threshold is stored the same way, and a lost race
	// leaves the newer object whole.
	large := bytes.Repeat([]byte("0123456789abcdef"), 1<<20) // 16 MiB
	if err := client.Put(ctx, "conditional/large", large); err != nil {
		t.Fatal(err)
	}
	body, etag, err := storage.GetStreamWithETag(ctx, client, "conditional/large")
	if err != nil {
		t.Fatal(err)
	}
	read, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil || !bytes.Equal(read, large) {
		t.Fatalf("reading the large object: %d bytes, %v", len(read), err)
	}
	newer := []byte("written by somebody else")
	if err := other.Put(ctx, "conditional/large", newer); err != nil {
		t.Fatal(err)
	}
	sealed := append([]byte("re-encrypted "), large...)
	err = storage.PutStreamIfMatch(ctx, client, "conditional/large", bytes.NewReader(sealed), int64(len(sealed)), etag)
	if !errors.Is(err, storage.ErrObjectChanged) {
		t.Fatalf("a lost race: %v, want ErrObjectChanged", err)
	}
	if got, err := client.Get(ctx, "conditional/large"); err != nil || !bytes.Equal(got, newer) {
		t.Fatalf("the newer object after a lost race: %q, %v", got, err)
	}
	// A winner replaces exactly the version it read.
	_, etag, err = storage.GetWithETag(ctx, client, "conditional/large")
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.PutStreamIfMatch(ctx, client, "conditional/large", bytes.NewReader(sealed), int64(len(sealed)), etag); err != nil {
		t.Fatalf("overwriting the version that was read: %v", err)
	}
	if got, err := client.Get(ctx, "conditional/large"); err != nil || !bytes.Equal(got, sealed) {
		t.Fatalf("the stored object after the overwrite: %d bytes, %v", len(got), err)
	}
	// An empty body keeps the condition too.
	_, etag, err = storage.GetWithETag(ctx, client, "conditional/large")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Put(ctx, "conditional/large", newer); err != nil {
		t.Fatal(err)
	}
	if err := storage.PutStreamIfMatch(ctx, client, "conditional/large", bytes.NewReader(nil), 0, etag); !errors.Is(err, storage.ErrObjectChanged) {
		t.Fatalf("an empty overwrite after a lost race: %v, want ErrObjectChanged", err)
	}
}

func TestAzureImmutable(t *testing.T) {
	fixture := newAzuriteFixture(t)
	storagetest.RunImmutable(t, fixture.client(t, fixture.transport, 0))
}

func TestAzureStatePublicationSurvivesLostUploadResponse(t *testing.T) {
	fixture := newAzuriteFixture(t)
	raw := []byte(`{"version":4,"serial":1}`)
	digest := sha256.Sum256(raw)
	reservation := &models.StatePublication{
		ID:          uuid.New(),
		WorkspaceID: "ws-azure-publication",
		Digest:      digest[:],
		Size:        int64(len(raw)),
	}
	var uploads, readbacks atomic.Int32
	var dropped atomic.Bool
	dropUploadResponse := azureRoundTrip(func(req *http.Request) (*http.Response, error) {
		var attempt int32
		if req.Method == http.MethodPut {
			attempt = uploads.Add(1)
		}
		res, err := fixture.transport.RoundTrip(req)
		if err == nil && req.Method == http.MethodGet && res.StatusCode == http.StatusOK &&
			strings.HasSuffix(req.URL.Path, "/"+reservation.ObjectKey()) {
			readbacks.Add(1)
		}
		if err != nil || attempt != 1 || res.StatusCode != http.StatusCreated ||
			!strings.HasSuffix(req.URL.Path, "/"+reservation.ObjectKey()) || req.URL.Query().Get("comp") != "" {
			return res, err
		}
		if err := res.Body.Close(); err != nil {
			t.Errorf("closing the accepted upload response: %v", err)
		}
		dropped.Store(true)
		return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	})
	client := fixture.client(t, dropUploadResponse, 0)
	service := state.NewService(nil, nil, nil, client, nil, azureTestSealer(t))

	if err := service.VerifyStatePublication(t.Context(), reservation, raw, true); err != nil {
		t.Errorf("verifying the state publication after the lost answer: %v", err)
	}
	if !dropped.Load() {
		t.Error("the transport did not drop an accepted Put Blob response")
	}
	if got := readbacks.Load(); got != 1 {
		t.Errorf("the write call received %d successful readbacks, want 1", got)
	}
	if err := service.VerifyStatePublication(t.Context(), reservation, raw, false); err != nil {
		t.Errorf("verifying the state publication without a write: %v", err)
	}
	if got := readbacks.Load(); got != 2 {
		t.Errorf("both calls received %d successful readbacks, want 2", got)
	}
	if got := uploads.Load(); got != 1 {
		t.Errorf("sent %d upload requests across both calls, want 1", got)
	}
}

func TestAzureArtifactsAreSealedAtRest(t *testing.T) {
	fixture := newAzuriteFixture(t)
	sealer := azureTestSealer(t)
	client := storage.NewSealed(fixture.client(t, fixture.transport, 0), sealer, storage.ArtifactSealRules()...)
	marker := []byte("private test artifact contents")
	archive := append([]byte("\x1f\x8b\x08"), marker...)
	for _, key := range []string{
		"configuration-versions/cv-azure/config.tar.gz",
		"playbooks/pb-azure/snapshot.tar.gz",
	} {
		t.Run(key, func(t *testing.T) {
			if err := client.Put(t.Context(), key, archive); err != nil {
				t.Fatalf("writing sealed artifact: %v", err)
			}
			response, err := fixture.container.NewBlobClient(key).DownloadStream(t.Context(), nil)
			if err != nil {
				t.Fatalf("downloading raw artifact: %v", err)
			}
			defer func() {
				if err := response.Body.Close(); err != nil {
					t.Errorf("closing raw artifact: %v", err)
				}
			}()
			stored, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatalf("reading raw artifact: %v", err)
			}
			if bytes.Contains(stored, marker) {
				t.Error("the raw artifact contains the plaintext marker")
			}
			opened, err := sealer.DecryptAtRest(stored, nil)
			if err != nil || !bytes.Equal(opened, archive) {
				t.Errorf("opening the raw artifact did not recover the archive: %v", err)
			}
		})
	}
}

func TestAzureUploadRefusesRedirects(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			const payload = "blob contents"
			var redirected atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				redirected.Add(1)
				w.WriteHeader(http.StatusCreated)
			}))
			t.Cleanup(target.Close)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				body, err := io.ReadAll(req.Body)
				if req.Method != http.MethodPut || string(body) != payload || err != nil {
					t.Errorf("primary endpoint received %s with body %q and error %v, want PUT with %q", req.Method, body, err, payload)
				}
				w.Header().Set("Location", target.URL+req.URL.Path)
				w.WriteHeader(status)
			}))
			t.Cleanup(server.Close)

			client := newAzureTLSClient(t, server, "container")
			err := client.Put(t.Context(), "blob", []byte(payload))
			var responseErr *azcore.ResponseError
			if !errors.As(err, &responseErr) || responseErr.StatusCode != status {
				t.Errorf("Put returned %v, want an HTTP %d error", err, status)
			}
			if got := redirected.Load(); got != 0 {
				t.Errorf("redirect target received %d requests, want 0", got)
			}
		})
	}
}

func TestAzureBare404DistinguishesMissingObjectFromMissingContainer(t *testing.T) {
	for _, tc := range []struct {
		name         string
		container    int
		listing      string
		wantNotFound bool
	}{
		{
			name:         "existing container",
			container:    http.StatusOK,
			listing:      "<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>",
			wantNotFound: true,
		},
		{name: "missing container", container: http.StatusNotFound},
		{name: "denied container", container: http.StatusForbidden},
		{name: "empty listing response", container: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := azureTestContainerName()
			var gets, heads, deletes, listings atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				path := "/testaccount/" + name
				switch {
				case req.Method == http.MethodGet && req.URL.Path == path+"/missing":
					gets.Add(1)
					w.WriteHeader(http.StatusNotFound)
				case req.Method == http.MethodHead && req.URL.Path == path+"/missing":
					heads.Add(1)
					w.WriteHeader(http.StatusNotFound)
				case req.Method == http.MethodDelete && req.URL.Path == path+"/missing":
					deletes.Add(1)
					w.WriteHeader(http.StatusNotFound)
				case req.Method == http.MethodGet && req.URL.Path == path && req.URL.Query().Get("comp") == "list":
					listings.Add(1)
					if got := req.URL.Query().Get("maxresults"); got != "1" {
						t.Errorf("listing maxresults = %q, want 1", got)
					}
					w.Header().Set("Content-Type", "application/xml")
					w.WriteHeader(tc.container)
					if _, err := io.WriteString(w, tc.listing); err != nil {
						t.Errorf("writing list response: %v", err)
					}
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			t.Cleanup(server.Close)

			client := newAzureTLSClient(t, server, name)
			checkRead := func(operation string, err error) {
				t.Helper()
				if err == nil || errors.Is(err, storage.ErrNotFound) != tc.wantNotFound {
					t.Errorf("%s returned %v, want an error with ErrNotFound match = %t", operation, err, tc.wantNotFound)
				}
				if tc.container != http.StatusOK {
					var response *azcore.ResponseError
					if !errors.As(err, &response) || response.StatusCode != tc.container {
						t.Errorf("%s returned %v, want the container's HTTP %d", operation, err, tc.container)
					}
				}
			}
			_, err := client.Get(t.Context(), "missing")
			checkRead("Get", err)
			stream, err := client.GetStream(t.Context(), "missing")
			if stream != nil {
				if err := stream.Close(); err != nil {
					t.Errorf("closing unexpected stream: %v", err)
				}
			}
			checkRead("GetStream", err)
			_, err = client.Stat(t.Context(), "missing")
			checkRead("Stat", err)
			err = client.Delete(t.Context(), "missing")
			if (err == nil) != tc.wantNotFound || errors.Is(err, storage.ErrNotFound) {
				t.Errorf("Delete returned %v, want success = %t and no ErrNotFound", err, tc.wantNotFound)
			}
			pages := 0
			err = client.ListPages(t.Context(), "", func(objects []storage.ObjectInfo) error {
				pages++
				if len(objects) != 0 {
					t.Errorf("listing returned %d objects, want 0", len(objects))
				}
				return nil
			})
			wantPages := 0
			if tc.wantNotFound {
				wantPages = 1
			}
			if (err == nil) != tc.wantNotFound || pages != wantPages {
				t.Errorf("ListPages returned %v and visited %d pages, want success = %t and %d pages", err, pages, tc.wantNotFound, wantPages)
			}
			if gets.Load() != 2 || heads.Load() != 1 || deletes.Load() != 1 || listings.Load() != 5 {
				t.Errorf("got %d GET, %d HEAD, %d DELETE and %d list requests, want 2, 1, 1 and 5",
					gets.Load(), heads.Load(), deletes.Load(), listings.Load())
			}
		})
	}
}

func TestAzurePutStreamUsesRemainingBytes(t *testing.T) {
	const prefix, suffix = "already read: ", "remaining bytes"
	for _, tc := range []struct {
		name string
		size int64
	}{
		{name: "exact size", size: int64(len(suffix))},
		{name: "too short", size: int64(len(suffix) + 1)},
		{name: "too long", size: int64(len(suffix) - 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				requests.Add(1)
				body, err := io.ReadAll(req.Body)
				if req.Method != http.MethodPut || req.URL.Path != "/testaccount/container/blob" || string(body) != suffix || err != nil {
					t.Errorf("received %s %s with body %q and error %v, want a Put Blob with %q", req.Method, req.URL, body, err, suffix)
				}
				w.WriteHeader(http.StatusCreated)
			}))
			t.Cleanup(server.Close)

			client := newAzureTLSClient(t, server, "container")
			reader := strings.NewReader(prefix + suffix)
			if _, err := reader.Seek(int64(len(prefix)), io.SeekStart); err != nil {
				t.Fatalf("positioning stream at the suffix: %v", err)
			}
			err := client.PutStream(t.Context(), "blob", reader, tc.size)
			if tc.size == int64(len(suffix)) {
				if got := requests.Load(); err != nil || got != 1 {
					t.Errorf("PutStream returned %v and sent %d requests, want success and 1 request", err, got)
				}
			} else if got := requests.Load(); err == nil || got != 0 {
				t.Errorf("PutStream returned %v and sent %d requests, want a size error and 0 requests", err, got)
			}
		})
	}
}

func newAzureTLSClient(t *testing.T, server *httptest.Server, name string) *azureClient {
	t.Helper()
	key := base64.StdEncoding.EncodeToString(make([]byte, 64))
	client, err := newAzureClient(server.URL+"/testaccount", "testaccount", key, name, azureOptions{transport: server.Client(), pageSize: 1})
	if err != nil {
		t.Fatalf("opening Azure storage for the TLS fixture: %v", err)
	}
	return client
}

func TestAzureInterruptedReadKeepsTheOriginalVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace bool
	}{
		{name: "unchanged"},
		{name: "replaced", replace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newAzuriteFixture(t)
			const key = "interrupted-read"
			original := bytes.Repeat([]byte("original"), 1024)
			half := len(original) / 2
			ctx := t.Context()
			sdk := fixture.container.NewBlockBlobClient(key)
			uploaded, err := sdk.Upload(ctx, streaming.NopCloser(bytes.NewReader(original)), nil)
			if err != nil {
				t.Fatalf("seeding blob: %v", err)
			}
			if uploaded.ETag == nil {
				t.Fatal("the seed upload returned no ETag")
			}

			var requests atomic.Int32
			interrupt := azureRoundTrip(func(req *http.Request) (*http.Response, error) {
				res, err := fixture.transport.RoundTrip(req)
				if err != nil || req.Method != http.MethodGet || !strings.HasSuffix(req.URL.Path, "/"+key) {
					return res, err
				}
				if requests.Add(1) == 1 {
					res.Body = &interruptedBlobBody{
						ReadCloser: res.Body,
						prefix:     io.LimitedReader{R: res.Body, N: int64(half)},
					}
				} else {
					// The SDK stores the header under its lowercase name, which Header.Get does not find.
					var rangeHeader string
					for name, values := range req.Header {
						if strings.EqualFold(name, "x-ms-range") {
							rangeHeader = strings.Join(values, ",")
						}
					}
					if want := fmt.Sprintf("bytes=%d-", half); rangeHeader != want {
						t.Errorf("resumed range = %q, want %q", rangeHeader, want)
					}
					if got := req.Header.Get("If-Match"); got != string(*uploaded.ETag) {
						t.Errorf("resumed If-Match = %q, want %q", got, *uploaded.ETag)
					}
				}
				return res, nil
			})
			client := fixture.client(t, interrupt, 0)
			stream, err := client.GetStream(ctx, key)
			if err != nil {
				t.Fatalf("opening blob stream: %v", err)
			}
			defer func() {
				if err := stream.Close(); err != nil {
					t.Errorf("closing blob stream: %v", err)
				}
			}()
			prefix := make([]byte, half)
			if _, err := io.ReadFull(stream, prefix); err != nil || !bytes.Equal(prefix, original[:half]) {
				t.Fatalf("reading the original prefix: %v", err)
			}
			if tc.replace {
				replacement := bytes.Repeat([]byte("replaced"), 1024)
				if _, err := sdk.Upload(ctx, streaming.NopCloser(bytes.NewReader(replacement)), nil); err != nil {
					t.Fatalf("replacing the blob during the read: %v", err)
				}
			}

			tail, err := io.ReadAll(stream)
			if tc.replace {
				var responseError *azcore.ResponseError
				if !errors.As(err, &responseError) || responseError.StatusCode != http.StatusPreconditionFailed || len(tail) != 0 {
					t.Errorf("resuming a replaced blob returned %d bytes and %v, want 0 bytes and HTTP 412", len(tail), err)
				}
			} else if err != nil || !bytes.Equal(tail, original[half:]) {
				t.Errorf("resuming the original blob returned %d bytes and %v, want the original tail", len(tail), err)
			}
			if got := requests.Load(); got != 2 {
				t.Errorf("sent %d download requests, want the initial read and one resume", got)
			}
		})
	}
}

// interruptedBlobBody delivers the real response up to the drop point. The SDK
// closes the interrupted body before requesting the remaining bytes.
type interruptedBlobBody struct {
	io.ReadCloser
	prefix io.LimitedReader
}

func (b *interruptedBlobBody) Read(p []byte) (int, error) {
	if b.prefix.N == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	return b.prefix.Read(p)
}

type azureRoundTrip func(*http.Request) (*http.Response, error)

func (f azureRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type azureFixture struct {
	endpoint, account, key, name string
	transport                    *http.Transport
	container                    *container.Client
	deleted                      bool
}

func azureTestEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required. Run with scripts/azure-storage-emulators.sh.", name)
	}
	return value
}

func azureTestContainerName() string {
	return "storagetest-" + strings.ToLower(rand.Text())
}

func newAzuriteFixture(t *testing.T) *azureFixture {
	t.Helper()
	return newAzureFixture(t, azureTestEnv(t, "AZURE_TEST_BLOB_ENDPOINT"))
}

func newAzureFixture(t *testing.T, endpoint string) *azureFixture {
	t.Helper()
	account := azureTestEnv(t, "AZURE_TEST_ACCOUNT")
	key := azureTestEnv(t, "AZURE_TEST_ACCOUNT_KEY")
	cert, err := os.ReadFile(azureTestEnv(t, "AZURE_TEST_CA_FILE"))
	if err != nil {
		t.Fatalf("reading the Azure emulator CA: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("AZURE_TEST_CA_FILE contains no certificates")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	credential, err := azblob.NewSharedKeyCredential(account, key)
	if err != nil {
		t.Fatalf("creating the emulator account credential: %v", err)
	}
	sdk, err := azblob.NewClientWithSharedKeyCredential(endpoint, credential, &azblob.ClientOptions{
		ClientOptions: azcore.ClientOptions{Transport: &http.Client{Transport: transport}},
	})
	if err != nil {
		t.Fatalf("opening the emulator SDK client: %v", err)
	}
	name := azureTestContainerName()
	fixture := &azureFixture{
		endpoint:  endpoint,
		account:   account,
		key:       key,
		name:      name,
		transport: transport,
		container: sdk.ServiceClient().NewContainerClient(name),
	}
	if _, err := fixture.container.Create(t.Context(), nil); err != nil {
		t.Fatalf("creating test container %q: %v", name, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 15*time.Second)
		defer cancel()
		if err := fixture.deleteContainer(ctx); err != nil {
			t.Errorf("deleting test container %q: %v", name, err)
		}
	})
	return fixture
}

func (f *azureFixture) deleteContainer(ctx context.Context) error {
	if f.deleted {
		return nil
	}
	if _, err := f.container.Delete(ctx, nil); err != nil {
		return err
	}
	f.deleted = true
	return nil
}

func (f *azureFixture) client(t *testing.T, transport http.RoundTripper, pageSize int32) *azureClient {
	t.Helper()
	client, err := newAzureClient(f.endpoint, f.account, f.key, f.name, azureOptions{
		transport: &http.Client{Transport: transport},
		pageSize:  pageSize,
	})
	if err != nil {
		t.Fatalf("opening Azure storage: %v", err)
	}
	return client
}

func azureTestSealer(t *testing.T) *crypto.CryptoService {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generating the test encryption key: %v", err)
	}
	sealer, err := crypto.NewCryptoService(key)
	if err != nil {
		t.Fatalf("creating the test sealer: %v", err)
	}
	return sealer
}

// A missing object is an expected answer that callers log, so the error is one line and leaves out the
// response of the SDK, which repeats the address, the headers and the body.
func TestAzureMissingObjectErrorIsOneLine(t *testing.T) {
	for _, tc := range []struct{ name, code, want string }{
		{name: "with a code", code: "BlobNotFound", want: `BlobNotFound`},
		{name: "bare 404", want: `HTTP 404 without an error code`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				if req.URL.Query().Get("comp") == "list" {
					_, _ = io.WriteString(w, "<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>")
					return
				}
				if tc.code != "" {
					w.Header().Set("x-ms-error-code", tc.code)
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(server.Close)
			client := newAzureTLSClient(t, server, "container")
			_, getErr := client.Get(t.Context(), "runs/run-1/logs/apply.log")
			_, statErr := client.Stat(t.Context(), "runs/run-1/logs/apply.log")
			for operation, err := range map[string]error{
				`opening blob "runs/run-1/logs/apply.log"`:  getErr,
				`checking blob "runs/run-1/logs/apply.log"`: statErr,
			} {
				if !errors.Is(err, storage.ErrNotFound) {
					t.Errorf("got %v, want an error that matches ErrNotFound", err)
					continue
				}
				if want := operation + `: object not found in container "container" (` + tc.want + `)`; err.Error() != want {
					t.Errorf("got the error %q, want %q", err, want)
				}
			}
		})
	}
}
