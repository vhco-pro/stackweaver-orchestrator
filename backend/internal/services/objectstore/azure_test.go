// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package objectstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/storage"
)

func TestAzureGetRange(t *testing.T) {
	for _, tc := range []struct {
		name, header, want string
		offset, limit      int
	}{
		{name: "first chunk", header: "bytes=0-2", want: "012", limit: 3},
		{name: "later chunk", header: "bytes=4-6", want: "456", offset: 4, limit: 3},
		{name: "through EOF", header: "bytes=8-", want: "89", offset: 8},
		{name: "at EOF", header: "bytes=10-12", offset: 10, limit: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("X-Ms-Range"); got != tc.header {
					t.Errorf("blob range = %q, want %q", got, tc.header)
				}
				r.Header.Set("Range", r.Header.Get("X-Ms-Range"))
				w.Header().Set("ETag", `"log-version"`)
				http.ServeContent(w, r, "run.log", time.Time{}, strings.NewReader("0123456789"))
			}))
			t.Cleanup(server.Close)
			key := base64.StdEncoding.EncodeToString(make([]byte, 64))
			client, err := newAzureClient(server.URL+"/testaccount", "testaccount", key, "container", azureOptions{transport: server.Client()})
			if err != nil {
				t.Fatalf("opening Azure storage: %v", err)
			}
			got, err := storage.GetRange(t.Context(), client, "run.log", tc.offset, tc.limit)
			if err != nil || string(got) != tc.want {
				t.Fatalf("getting the blob range: got %q with error %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestAzureHTTPClientHealthChecks(t *testing.T) {
	client := azureHTTPClient(nil)
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.HTTP2 == nil {
		t.Fatal("the default Azure client has no HTTP/2 health check configuration")
	}
	if got := transport.HTTP2.SendPingTimeout; got != 10*time.Second {
		t.Errorf("HTTP/2 idle ping interval = %s, want 10s", got)
	}
	if got := transport.HTTP2.PingTimeout; got != 5*time.Second {
		t.Errorf("HTTP/2 ping timeout = %s, want 5s", got)
	}
}

// TestAzureStalledDownloadResumes stops all traffic on the connection in the middle of a download,
// without closing it. Only the health checks notice that, and the read must then go on with the
// remaining bytes of the same version.
func TestAzureStalledDownloadResumes(t *testing.T) {
	const etag = `"0x8DFIRSTVERSION"`
	content := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	half := len(content) / 2

	var downloads atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.ProtoMajor != 2 {
			t.Errorf("the download uses %s, want HTTP/2", req.Proto)
		}
		w.Header().Set("ETag", etag)
		if downloads.Add(1) == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(content)))
			_, _ = w.Write(content[:half])
			_ = http.NewResponseController(w).Flush()
			<-req.Context().Done()
			return
		}
		if got, want := req.Header.Get("X-Ms-Range"), fmt.Sprintf("bytes=%d-", half); got != want {
			t.Errorf("resumed range = %q, want %q", got, want)
		}
		if got := req.Header.Get("If-Match"); got != etag {
			t.Errorf("resumed If-Match = %q, want %q", got, etag)
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", half, len(content)-1, len(content)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(content[half:])
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	relay := newStallingRelay(t, server.Listener.Addr().String())

	httpClient := azureHTTPClient(nil)
	transport := httpClient.Transport.(*http.Transport)
	t.Cleanup(transport.CloseIdleConnections)
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.TLSClientConfig.NextProtos = nil
	// The same checks as in production, at a pace for a test.
	transport.HTTP2.SendPingTimeout = 200 * time.Millisecond
	transport.HTTP2.PingTimeout = 200 * time.Millisecond

	key := base64.StdEncoding.EncodeToString(make([]byte, 64))
	client, err := newAzureClient("https://"+relay.address+"/testaccount", "testaccount", key, "container", azureOptions{transport: httpClient})
	if err != nil {
		t.Fatalf("opening Azure storage: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stream, err := client.GetStream(ctx, "blob")
	if err != nil {
		t.Fatalf("opening the blob stream: %v", err)
	}
	defer func() { _ = stream.Close() }()
	got := make([]byte, half)
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("reading the first half: %v", err)
	}
	relay.stalled.Store(true)
	rest, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("reading on after the stall: %v", err)
	}
	if !bytes.Equal(append(got, rest...), content) {
		t.Error("the download differs from the blob")
	}
	if n := downloads.Load(); n != 2 {
		t.Errorf("sent %d download requests, want the first and one that resumes", n)
	}
}

// stallingRelay passes TCP connections on to a server. While stalled is set its first connection
// stays open and swallows everything, like a path that drops packets.
type stallingRelay struct {
	address string
	stalled atomic.Bool
}

func newStallingRelay(t *testing.T, target string) *stallingRelay {
	t.Helper()
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for the relay: %v", err)
	}
	relay := &stallingRelay{address: listener.Addr().String()}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
	})
	pass := func(to, from net.Conn, first bool) {
		defer func() { _ = to.Close() }()
		buffer := make([]byte, 32<<10)
		for {
			n, err := from.Read(buffer)
			if err != nil {
				return
			}
			if first && relay.stalled.Load() {
				continue
			}
			if _, err := to.Write(buffer[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		var dialer net.Dialer
		for first := true; ; first = false {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			upstream, err := dialer.DialContext(ctx, "tcp", target)
			if err != nil {
				_ = client.Close()
				return
			}
			context.AfterFunc(ctx, func() {
				_ = client.Close()
				_ = upstream.Close()
			})
			go pass(upstream, client, first)
			go pass(client, upstream, first)
		}
	}()
	return relay
}

// TestAzurePutStreamRefusesWhatOneUploadCannotHold: the size limit is checked before the stream is
// read, so a client without a container answers.
func TestAzurePutStreamRefusesWhatOneUploadCannotHold(t *testing.T) {
	reader := bytes.NewReader([]byte("data"))
	err := (&azureClient{}).PutStream(t.Context(), "key", reader, maxAzureUploadSize+1)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("PutStream above the limit = %v, want a refusal", err)
	}
	if reader.Len() != 4 {
		t.Errorf("the refused stream was read: %d of 4 bytes left", reader.Len())
	}
}

// Requests to the store count; those of the sign-in do not, which is why the client is copied.
func TestAzureObservesRequests(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodHead {
			w.Header().Set("X-Ms-Error-Code", "BlobNotFound")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(server.Close)
	transport := server.Client()
	before := transport.Transport
	var got []string
	client, err := newAzureClient(server.URL, "account", "a2V5", "container", azureOptions{
		transport: transport,
		observe:   func(operation, result string) { got = append(got, operation+" "+result) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Delete(t.Context(), "key"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Stat(t.Context(), "key"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Stat of a missing object: %v", err)
	}
	if len(got) < 2 || got[0] != "delete ok" || got[1] != "stat not_found" {
		t.Errorf("observed %q, want the delete and the missing object first", got)
	}
	if transport.Transport != before {
		t.Error("the client the sign-in shares was changed")
	}
}
