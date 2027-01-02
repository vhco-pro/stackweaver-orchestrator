// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package objectstore

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/storage"
)

const maxAzureUploadSize = 5000 << 20

type azureOptions struct {
	transport *http.Client
	pageSize  int32
	observe   storage.ObserveRequest
}

type azureClient struct {
	container *container.Client
	name      string // of the container
	pageSize  int32
}

var (
	_ storage.Client          = (*azureClient)(nil)
	_ storage.ImmutableWriter = (*azureClient)(nil)
)

// The conditional overwrites that the key re-encryption needs (the interfaces are the storage package's own).
var (
	_ interface {
		GetWithETag(context.Context, string) ([]byte, string, error)
		PutIfMatch(context.Context, string, []byte, string) error
	} = (*azureClient)(nil)
	_ interface {
		GetStreamWithETag(context.Context, string) (io.ReadCloser, string, error)
		PutStreamIfMatch(context.Context, string, io.ReadSeeker, int64, string) error
	} = (*azureClient)(nil)
)

func newAzureClient(endpoint, account, key, containerName string, options azureOptions) (*azureClient, error) {
	if account == "" {
		return nil, &SignInConfigError{message: "STORAGE_AZURE_ACCOUNT is required for Azure storage"}
	}
	if containerName == "" {
		return nil, &SignInConfigError{message: "STORAGE_BUCKET is required for Azure storage"}
	}
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" ||
		address.User != nil || address.RawQuery != "" || address.ForceQuery || address.Fragment != "" {
		return nil, &SignInConfigError{message: "STORAGE_AZURE_ENDPOINT must be an HTTPS service address without credentials, a query or a fragment"}
	}
	client := azureHTTPClient(options.transport)
	// The sign-in uses client itself, so that only the requests to the store count.
	store := *client
	if options.observe != nil {
		store.Transport = storage.ObserveRequests(cmp.Or(store.Transport, http.DefaultTransport), options.observe)
	}
	sdkOptions := &azblob.ClientOptions{ClientOptions: azcore.ClientOptions{Transport: &store}}
	method := "account key"
	var sdk *azblob.Client
	if key != "" {
		credential, keyErr := azblob.NewSharedKeyCredential(account, key)
		if keyErr != nil {
			return nil, &SignInConfigError{message: "STORAGE_AZURE_ACCOUNT_KEY must be base64"}
		}
		sdk, err = azblob.NewClientWithSharedKeyCredential(endpoint, credential, sdkOptions)
	} else {
		method = "workload identity"
		credential, identityErr := newWorkloadIdentity(client)
		if identityErr != nil {
			return nil, identityErr
		}
		sdk, err = azblob.NewClient(endpoint, credential, sdkOptions)
	}
	if err != nil {
		return nil, fmt.Errorf("opening Azure storage: %w", err)
	}
	logger.Info("Azure storage sign-in", "method", method, "account", account, "container", containerName)
	return &azureClient{
		container: sdk.ServiceClient().NewContainerClient(containerName),
		name:      containerName,
		pageSize:  options.pageSize,
	}, nil
}

func azureHTTPClient(override *http.Client) *http.Client {
	client := http.Client{}
	if override != nil {
		client = *override
	} else {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		// Match the Azure SDK's HTTP/2 connection health checks.
		transport.HTTP2 = &http.HTTP2Config{
			SendPingTimeout: 10 * time.Second,
			PingTimeout:     5 * time.Second,
		}
		client.Transport = transport
	}
	// Keep requests at the configured primary endpoint.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func (c *azureClient) Put(ctx context.Context, key string, data []byte) error {
	return c.upload(ctx, key, bytes.NewReader(data), nil)
}

func (c *azureClient) PutImmutable(ctx context.Context, key string, data []byte) error {
	ctx = policy.WithRetryOptions(ctx, policy.RetryOptions{MaxRetries: -1})
	return c.upload(ctx, key, bytes.NewReader(data), &blockblob.UploadOptions{
		AccessConditions: &blob.AccessConditions{
			ModifiedAccessConditions: &blob.ModifiedAccessConditions{IfNoneMatch: to.Ptr(azcore.ETag("*"))},
		},
	})
}

func (c *azureClient) upload(ctx context.Context, key string, reader io.ReadSeeker, options *blockblob.UploadOptions) error {
	_, err := c.container.NewBlockBlobClient(key).Upload(ctx, streaming.NopCloser(reader), options)
	if err != nil {
		return fmt.Errorf("uploading blob %q: %w", key, err)
	}
	return nil
}

func (c *azureClient) PutStream(ctx context.Context, key string, reader io.Reader, size int64) error {
	return c.putStream(ctx, key, reader, size, nil)
}

// putStream is PutStream with the options of the one upload request that stores the blob.
func (c *azureClient) putStream(ctx context.Context, key string, reader io.Reader, size int64, options *blockblob.UploadOptions) error {
	if size > maxAzureUploadSize {
		return fmt.Errorf("uploading blob %q: size %d exceeds the %d byte limit", key, size, maxAzureUploadSize)
	}
	if seeker, ok := reader.(io.ReadSeeker); ok && size >= 0 {
		start, err := seeker.Seek(0, io.SeekCurrent)
		if err == nil {
			end, endErr := seeker.Seek(0, io.SeekEnd)
			if _, err := seeker.Seek(start, io.SeekStart); err != nil {
				return fmt.Errorf("restoring the stream position for blob %q: %w", key, err)
			}
			if endErr == nil {
				remaining := max(0, end-start)
				if remaining != size {
					return fmt.Errorf("uploading blob %q: stream has %d bytes remaining, expected %d", key, remaining, size)
				}
				if remaining == 0 {
					return c.upload(ctx, key, bytes.NewReader(nil), options)
				}
				return c.upload(ctx, key, remainingStream{ReadSeeker: seeker, start: start}, options)
			}
		}
	}

	file, err := os.CreateTemp("", "stackweaver-azure-*")
	if err != nil {
		return fmt.Errorf("creating a temporary file for blob %q: %w", key, err)
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	if err := spoolAzureStream(file, reader, size); err != nil {
		return fmt.Errorf("preparing stream for blob %q: %w", key, err)
	}
	return c.upload(ctx, key, file, options)
}

// GetWithETag reads a blob and the ETag of those same bytes.
func (c *azureClient) GetWithETag(ctx context.Context, key string) ([]byte, string, error) {
	body, etag, err := c.GetStreamWithETag(ctx, key)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, "", fmt.Errorf("reading blob %q: %w", key, err)
	}
	return data, etag, nil
}

// GetStreamWithETag opens a blob and returns the ETag of the bytes the stream reads. The SDK's retry
// reader asks again for the rest of the blob only while that ETag still matches, so a stream never
// mixes two versions.
func (c *azureClient) GetStreamWithETag(ctx context.Context, key string) (io.ReadCloser, string, error) {
	response, err := c.container.NewBlobClient(key).DownloadStream(ctx, nil)
	if err != nil {
		return nil, "", fmt.Errorf("opening blob %q: %w", key, c.objectError(ctx, err))
	}
	if response.ETag == nil || *response.ETag == "" {
		_ = response.Body.Close()
		return nil, "", fmt.Errorf("opening blob %q: download response is missing an ETag", key)
	}
	return azureStream{
		ReadCloser: response.NewRetryReader(ctx, nil),
		size:       valueOrZero(response.ContentLength),
	}, string(*response.ETag), nil
}

// PutIfMatch replaces a blob only while it still has the ETag that was read.
func (c *azureClient) PutIfMatch(ctx context.Context, key string, data []byte, etag string) error {
	return c.PutStreamIfMatch(ctx, key, bytes.NewReader(data), int64(len(data)), etag)
}

// PutStreamIfMatch is PutIfMatch for a body of a known size. The condition rides on the one request
// that stores the blob, so nothing is visible before it holds. A blob that was replaced or deleted
// meanwhile is storage.ErrObjectChanged, and the request is never sent again: a repeat of a request
// that did succeed would find its own ETag changed.
func (c *azureClient) PutStreamIfMatch(ctx context.Context, key string, body io.ReadSeeker, size int64, etag string) error {
	if len(etag) < 3 || etag[0] != '"' || etag[len(etag)-1] != '"' {
		return fmt.Errorf("overwriting blob %q: the ETag must be a single strong one", key)
	}
	ctx = policy.WithRetryOptions(ctx, policy.RetryOptions{MaxRetries: -1})
	err := c.putStream(ctx, key, body, size, &blockblob.UploadOptions{
		AccessConditions: &blob.AccessConditions{
			ModifiedAccessConditions: &blob.ModifiedAccessConditions{IfMatch: to.Ptr(azcore.ETag(etag))},
		},
	})
	if err == nil {
		return nil
	}
	if bloberror.HasCode(err, bloberror.ConditionNotMet, bloberror.BlobNotFound) {
		return storage.ErrObjectChanged
	}
	var responseErr *azcore.ResponseError
	if errors.As(err, &responseErr) && (responseErr.StatusCode == http.StatusPreconditionFailed || responseErr.StatusCode == http.StatusNotFound) {
		return storage.ErrObjectChanged
	}
	return err
}

// remainingStream presents the caller's starting offset as position zero to the SDK.
type remainingStream struct {
	io.ReadSeeker
	start int64
}

func (r remainingStream) Seek(offset int64, whence int) (int64, error) {
	if whence == io.SeekStart {
		offset += r.start
	}
	position, err := r.ReadSeeker.Seek(offset, whence)
	return position - r.start, err
}

func spoolAzureStream(file *os.File, reader io.Reader, size int64) error {
	limit := size
	if size < 0 {
		limit = maxAzureUploadSize
	}
	written, err := io.Copy(file, io.LimitReader(reader, limit))
	if err != nil {
		return fmt.Errorf("copying the stream: %w", err)
	}
	if size >= 0 && written != size {
		return fmt.Errorf("reading %d bytes with a stated size of %d: %w", written, size, io.ErrUnexpectedEOF)
	}
	var extra [1]byte
	_, err = io.ReadFull(reader, extra[:])
	switch err {
	case nil:
		if size < 0 {
			return fmt.Errorf("reading beyond the upload limit of %d bytes", limit)
		}
		return fmt.Errorf("reading beyond the stated size of %d bytes", size)
	case io.EOF:
	default:
		return fmt.Errorf("checking the end of the stream: %w", err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewinding the stream: %w", err)
	}
	return nil
}

func (c *azureClient) Get(ctx context.Context, key string) ([]byte, error) {
	return c.get(ctx, key, nil)
}

func (c *azureClient) GetRange(ctx context.Context, key string, offset, limit int) ([]byte, error) {
	offset = max(0, offset)
	limit = max(0, limit)
	if offset == 0 && limit == 0 {
		return c.Get(ctx, key)
	}
	if offset > 0 {
		limit = min(limit, math.MaxInt-offset+1)
	}
	return c.get(ctx, key, &blob.DownloadStreamOptions{
		Range: blob.HTTPRange{Offset: int64(offset), Count: int64(limit)},
	})
}

func (c *azureClient) get(ctx context.Context, key string, options *blob.DownloadStreamOptions) ([]byte, error) {
	body, err := c.openStream(ctx, key, options)
	if err != nil {
		var responseErr *azcore.ResponseError
		if options != nil && errors.As(err, &responseErr) && responseErr.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("reading blob %q: %w", key, err)
	}
	return data, nil
}

type azureStream struct {
	io.ReadCloser
	size int64
}

func (s azureStream) Size() int64 { return s.size }

func (c *azureClient) GetStream(ctx context.Context, key string) (io.ReadCloser, error) {
	return c.openStream(ctx, key, nil)
}

func (c *azureClient) openStream(ctx context.Context, key string, options *blob.DownloadStreamOptions) (io.ReadCloser, error) {
	response, err := c.container.NewBlobClient(key).DownloadStream(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("opening blob %q: %w", key, c.objectError(ctx, err))
	}
	if response.ETag == nil || *response.ETag == "" {
		_ = response.Body.Close()
		return nil, fmt.Errorf("opening blob %q: download response is missing an ETag", key)
	}
	return azureStream{
		ReadCloser: response.NewRetryReader(ctx, nil),
		size:       valueOrZero(response.ContentLength),
	}, nil
}

func (c *azureClient) Stat(ctx context.Context, key string) (storage.ObjectInfo, error) {
	response, err := c.container.NewBlobClient(key).GetProperties(ctx, nil)
	if err != nil {
		return storage.ObjectInfo{}, fmt.Errorf("checking blob %q: %w", key, c.objectError(ctx, err))
	}
	return storage.ObjectInfo{
		Key:          key,
		Size:         valueOrZero(response.ContentLength),
		LastModified: valueOrZero(response.LastModified),
	}, nil
}

func (c *azureClient) Delete(ctx context.Context, key string) error {
	_, err := c.container.NewBlobClient(key).Delete(ctx, nil)
	if err == nil {
		return nil
	}
	err = c.objectError(ctx, err)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	return fmt.Errorf("deleting blob %q: %w", key, err)
}

// objectError checks container reachability when a blob 404 carries no error code.
func (c *azureClient) objectError(ctx context.Context, err error) error {
	var responseErr *azcore.ResponseError
	if !errors.As(err, &responseErr) || responseErr.StatusCode != http.StatusNotFound {
		return err
	}
	if responseErr.ErrorCode == string(bloberror.BlobNotFound) {
		return c.notFound(responseErr.ErrorCode)
	}
	if responseErr.ErrorCode != "" {
		return err
	}
	if probeErr := c.Ping(ctx); probeErr != nil {
		return probeErr
	}
	return c.notFound("HTTP 404 without an error code")
}

// notFound leaves out the SDK's error, whose text is the whole response over a dozen lines: a missing
// object is an expected answer that callers log.
func (c *azureClient) notFound(answer string) error {
	return fmt.Errorf("%w in container %q (%s)", storage.ErrNotFound, c.name, answer)
}

func (c *azureClient) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	var objects []storage.ObjectInfo
	err := c.ListPages(ctx, prefix, func(page []storage.ObjectInfo) error {
		objects = append(objects, page...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return objects, nil
}

func (c *azureClient) ListPages(ctx context.Context, prefix string, visit func([]storage.ObjectInfo) error) error {
	options := &container.ListBlobsFlatOptions{Prefix: to.Ptr(prefix)}
	if c.pageSize > 0 {
		options.MaxResults = to.Ptr(c.pageSize)
	}
	pager := c.container.NewListBlobsFlatPager(options)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("listing blobs with prefix %q: %w", prefix, err)
		}
		if page.Segment == nil {
			return fmt.Errorf("listing blobs with prefix %q: response is missing a listing segment", prefix)
		}
		objects := make([]storage.ObjectInfo, 0, len(page.Segment.BlobItems))
		for _, item := range page.Segment.BlobItems {
			if item == nil || item.Name == nil || item.Properties == nil {
				return fmt.Errorf("listing blobs with prefix %q: response has incomplete blob metadata", prefix)
			}
			objects = append(objects, storage.ObjectInfo{
				Key:          *item.Name,
				Size:         valueOrZero(item.Properties.ContentLength),
				LastModified: valueOrZero(item.Properties.LastModified),
			})
		}
		if err := visit(objects); err != nil {
			return err
		}
	}
	return nil
}

func (c *azureClient) Ping(ctx context.Context) error {
	pager := c.container.NewListBlobsFlatPager(&container.ListBlobsFlatOptions{MaxResults: to.Ptr(int32(1))})
	page, err := pager.NextPage(ctx)
	if err != nil {
		return fmt.Errorf("listing one blob to check the container: %w", err)
	}
	if page.Segment == nil {
		return errors.New("listing one blob to check the container: response is missing a listing segment")
	}
	return nil
}

func valueOrZero[T any](value *T) T {
	if value == nil {
		var zero T
		return zero
	}
	return *value
}
