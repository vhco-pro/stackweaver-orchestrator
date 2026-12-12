// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tlstest

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
)

// sslRequestCode is the code of PostgreSQL's SSLRequest message.
const sslRequestCode = 80877103

// FakePostgres answers PostgreSQL's SSLRequest with S and runs a TLS handshake with its
// certificate, then closes the connection. It reports each completed handshake and counts every
// connection it accepts.
type FakePostgres struct {
	ln         net.Listener
	accepted   atomic.Int32
	Handshakes chan string // the client certificate's common name, or empty
}

// NewFakePostgres listens on 127.0.0.1 until the test ends.
func NewFakePostgres(t testing.TB, cert tls.Certificate) *FakePostgres {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &FakePostgres{ln: ln, Handshakes: make(chan string, 64)}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.accepted.Add(1)
			go f.serve(c, cfg)
		}
	}()
	return f
}

func (f *FakePostgres) serve(c net.Conn, cfg *tls.Config) {
	defer func() { _ = c.Close() }()
	var req [8]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || binary.BigEndian.Uint32(req[4:]) != sslRequestCode {
		return
	}
	if _, err := c.Write([]byte{'S'}); err != nil {
		return
	}
	tc := tls.Server(c, cfg)
	if err := tc.HandshakeContext(context.Background()); err != nil {
		return
	}
	cn := ""
	if peers := tc.ConnectionState().PeerCertificates; len(peers) > 0 {
		cn = peers[0].Subject.CommonName
	}
	f.Handshakes <- cn
}

// Port is the port the server listens on.
func (f *FakePostgres) Port() int { return f.ln.Addr().(*net.TCPAddr).Port }

// Accepted is how many connections the server accepted.
func (f *FakePostgres) Accepted() int { return int(f.accepted.Load()) }

// Listener counts the TCP connections it accepts and closes each at once. It stands in for a
// database that must not be contacted.
type Listener struct {
	ln       net.Listener
	accepted atomic.Int32
}

// NewListener listens on 127.0.0.1 until the test ends.
func NewListener(t testing.TB) *Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	l := &Listener{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.accepted.Add(1)
			_ = c.Close()
		}
	}()
	return l
}

// Port is the port the listener listens on.
func (l *Listener) Port() int { return l.ln.Addr().(*net.TCPAddr).Port }

// Accepted is how many connections the listener accepted.
func (l *Listener) Accepted() int { return int(l.accepted.Load()) }
