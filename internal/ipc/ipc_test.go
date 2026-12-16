// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package ipc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRequest_RoundTrip(t *testing.T) {
	for _, want := range []Request{
		{Op: OpPing},
		{Op: OpGet, Name: "a name", Nonce: "nonce"},
		{Op: OpStore, Name: "ñame", Nonce: "n", Secret: "a\x00b", TTLSeconds: 60, AbsoluteExpirationSeconds: -1},
	} {
		var b bytes.Buffer
		if err := writeMessage(&b, want.marshal()); err != nil {
			t.Fatal(err)
		}
		got, err := ReadRequest(&b, 1024)
		if err != nil || *got != want {
			t.Errorf("read (%+v, %v), want %+v", got, err, want)
		}
	}
}

func TestReadRequest_Refuses(t *testing.T) {
	message := func(body []byte) []byte {
		var b bytes.Buffer
		if err := writeMessage(&b, body); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	body := (&Request{Op: OpStore, Name: "name", Secret: "secret"}).marshal()

	for n := range message(body) {
		if _, err := ReadRequest(bytes.NewReader(message(body)[:n]), 1024); err == nil {
			t.Errorf("a message cut at %d bytes was read", n)
		}
	}
	for n := range body {
		if _, err := ReadRequest(bytes.NewReader(message(body[:n])), 1024); !errors.Is(err, errMalformed) {
			t.Errorf("a body cut at %d bytes: %v", n, err)
		}
	}
	if _, err := ReadRequest(bytes.NewReader(message(append(body, 0))), 1024); !errors.Is(err, errMalformed) {
		t.Errorf("a body with more after it: %v", err)
	}
	if _, err := ReadRequest(strings.NewReader("PRI * HTTP/2.0\r\n\r\n"), 1024); !errors.Is(err, errNotOurs) {
		t.Errorf("another protocol: %v", err)
	}

	large := bytes.NewReader(message(body))
	if _, err := ReadRequest(large, int64(len(body))-1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
	if large.Len() != 0 {
		t.Errorf("%d bytes over the limit were left unread", large.Len())
	}
}

func FuzzReadRequest(f *testing.F) {
	var b bytes.Buffer
	if err := writeMessage(&b, (&Request{Op: OpGet, Name: "name"}).marshal()); err != nil {
		f.Fatal(err)
	}
	f.Add(b.Bytes())
	f.Fuzz(func(_ *testing.T, data []byte) {
		ReadRequest(bytes.NewReader(data), 1024) //nolint:errcheck,gosec // it must not panic
	})
}

// listen returns the path of a socket and the connections made to it.
func listen(t *testing.T) (path string, accepted <-chan *net.UnixConn) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() }) //nolint:errcheck,gosec
	conns := make(chan *net.UnixConn, 1)
	go func() {
		for {
			conn, err := l.AcceptUnix()
			if err != nil {
				return
			}
			conns <- conn
		}
	}()
	return path, conns
}

// A server that runs as another user is told nothing.
func TestCall_ForeignServer(t *testing.T) {
	path, conns := listen(t)
	euid = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { euid = os.Geteuid })

	if _, err := Call(t.Context(), path, &Request{Op: OpStore, Secret: "secret"}); !errors.Is(err, ErrForeignPeer) {
		t.Errorf("got %v, want %v", err, ErrForeignPeer)
	}
	conn := <-conns
	defer conn.Close() //nolint:errcheck
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("the server read %d bytes (%v), want none", n, err)
	}
	if _, err := CheckPeer(conn); !errors.Is(err, ErrForeignPeer) {
		t.Errorf("seen from the server: %v, want %v", err, ErrForeignPeer)
	}
}

// A server that takes the request and never answers does not hold the client.
func TestCall_EndsWithItsContext(t *testing.T) {
	path, _ := listen(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := Call(ctx, path, &Request{Op: OpPing}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want %v", err, context.DeadlineExceeded)
	}
}
