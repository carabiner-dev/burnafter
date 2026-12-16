// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carabiner-dev/burnafter/internal/server"
	"github.com/carabiner-dev/burnafter/options"
)

// newServerClient returns a client connected to a server that runs in the
// test's process, and a function that stops the server and waits for its end.
func newServerClient(t *testing.T, change func(*options.Common)) (c *Client, stop func() error) {
	t.Helper()
	opts := &options.Client{Common: options.DefaultServer.Common, Nonce: "nonce", NoFallbackMode: true}
	opts.SocketPath = filepath.Join(t.TempDir(), "s")
	if change != nil {
		change(&opts.Common)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	stop = sync.OnceValue(func() error {
		cancel()
		return <-ended
	})
	c = NewClient(opts, WithServerLauncher(func(_ context.Context, opts *options.Client) error {
		srv, err := server.NewServer(ctx, &options.Server{Common: opts.Common})
		if err != nil {
			return err
		}
		go func() { ended <- srv.Run(ctx) }()
		return nil
	}))
	if err := c.Connect(t.Context()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Errorf("the server ended with: %v", err)
		}
	})
	return c, stop
}

func TestServer_StoreGetPing(t *testing.T) {
	ctx := t.Context()
	c, stop := newServerClient(t, nil)
	if err := c.Ping(ctx); err != nil {
		t.Errorf("Ping: %v", err)
	}
	for _, secret := range []string{"v", "", "new\x00ñ", strings.Repeat("x", 1_000_000)} {
		if err := c.Store(ctx, "k", secret, options.WithTTL(60)); err != nil {
			t.Fatalf("Store: %v", err)
		}
		if got, err := c.Get(ctx, "k"); err != nil || got != secret {
			t.Errorf("Get = (%.10q, %v), want %.10q", got, err, secret)
		}
	}
	if _, err := c.Get(ctx, "missing"); err == nil || !strings.Contains(err.Error(), "secret not found") {
		t.Errorf("Get of a missing secret: %v", err)
	}

	// Another client of the same program does not know the nonce.
	opts := *c.options
	opts.Nonce = "other"
	other := NewClient(&opts, WithServerLauncher(c.launcher))
	if err := other.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if _, err := other.Get(ctx, "k"); err == nil {
		t.Error("a client with another nonce read the secret")
	}

	if err := stop(); err != nil {
		t.Errorf("the server ended with: %v", err)
	}
	if c.IsServerRunning(ctx) {
		t.Error("the server is running after it stopped")
	}
	if _, err := c.Get(ctx, "k"); err == nil {
		t.Error("a secret was read with no server")
	}
}

func TestServer_Delete(t *testing.T) {
	ctx := t.Context()
	c, _ := newServerClient(t, func(o *options.Common) { o.MaxSecrets = 2 })
	for _, name := range []string{"k", "other"} {
		if err := c.Store(ctx, name, "v", options.WithTTL(60)); err != nil {
			t.Fatalf("Store: %v", err)
		}
	}
	if err := c.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for what, err := range map[string]error{
		"Get":    func() error { _, err := c.Get(ctx, "k"); return err }(),
		"Delete": c.Delete(ctx, "k"),
	} {
		if err == nil || !strings.Contains(err.Error(), "secret not found") {
			t.Errorf("%s of a deleted secret: %v", what, err)
		}
	}
	if got, err := c.Get(ctx, "other"); err != nil || got != "v" {
		t.Errorf("the other secret: (%q, %v)", got, err)
	}

	// There is room for another, and the name can be used again.
	if err := c.Store(ctx, "k", "new", options.WithTTL(60)); err != nil {
		t.Errorf("Store after Delete: %v", err)
	}
	if got, err := c.Get(ctx, "k"); err != nil || got != "new" {
		t.Errorf("Get = (%q, %v), want new", got, err)
	}
}

func TestServer_Limits(t *testing.T) {
	ctx := t.Context()
	c, _ := newServerClient(t, func(o *options.Common) { o.MaxSecrets, o.MaxSecretSize = 1, 10 })

	// The second is larger than any request the server takes.
	for _, size := range []int{11, 10_000_000} {
		err := c.Store(ctx, "big", strings.Repeat("x", size), options.WithTTL(60))
		if err == nil || !strings.Contains(err.Error(), "maximum allowed size (10 bytes)") {
			t.Errorf("storing %d bytes: %v", size, err)
		}
	}
	if err := c.Store(ctx, "k", "v", options.WithTTL(60)); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := c.Store(ctx, "another", "v", options.WithTTL(60)); err == nil {
		t.Error("a second secret was stored, the limit being one")
	}
}

// The server holds as many secrets as it says, though the kernel keyring has
// no room for them.
func TestServer_MoreThanTheKeyringTakes(t *testing.T) {
	ctx := t.Context()
	c, _ := newServerClient(t, nil)
	secret := strings.Repeat("x", 2_000)
	for i := range c.options.MaxSecrets {
		if err := c.Store(ctx, fmt.Sprintf("k%d", i), secret, options.WithTTL(60)); err != nil {
			t.Fatalf("storing secret %d: %v", i, err)
		}
	}
	for i := range c.options.MaxSecrets {
		if got, err := c.Get(ctx, fmt.Sprintf("k%d", i)); err != nil || got != secret {
			t.Errorf("reading secret %d: %d bytes, %v", i, len(got), err)
		}
	}
}

// The absolute expiration is a date, as in the other modes.
func TestServer_AbsoluteExpiration(t *testing.T) {
	ctx := t.Context()
	c, _ := newServerClient(t, nil)
	for name, date := range map[string]time.Time{
		"past": time.Now().Add(-time.Minute), "future": time.Now().Add(time.Minute),
	} {
		if err := c.Store(ctx, name, "v", options.WithTTL(60), options.WithAbsoluteExpiration(date.Unix())); err != nil {
			t.Fatalf("Store: %v", err)
		}
	}
	if _, err := c.Get(ctx, "past"); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Errorf("Get of a secret past its date: %v", err)
	}
	if got, err := c.Get(ctx, "future"); err != nil || got != "v" {
		t.Errorf("Get = (%q, %v), want v", got, err)
	}
}

func TestServer_Concurrent(t *testing.T) {
	ctx := t.Context()
	c, _ := newServerClient(t, nil)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			name := fmt.Sprintf("k%d", i)
			if err := c.Store(ctx, name, name, options.WithTTL(60)); err != nil {
				t.Errorf("Store: %v", err)
			}
			if got, err := c.Get(ctx, name); err != nil || got != name {
				t.Errorf("Get = (%q, %v), want %q", got, err, name)
			}
		})
	}
	wg.Wait()
}

func TestServer_StopsWhenIdle(t *testing.T) {
	c, _ := newServerClient(t, func(o *options.Common) { o.InactivityTimeout = 200 * time.Millisecond })
	for range 50 {
		if !c.IsServerRunning(t.Context()) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("the server is still running")
}

// A server does not delete what is at its socket's path unless it is a socket.
func TestServer_KeepsWhatIsNotASocket(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "dir")
	if err := os.MkdirAll(filepath.Join(dir, "precious"), 0o700); err != nil {
		t.Fatal(err)
	}
	opts := &options.Server{Common: options.DefaultServer.Common}
	opts.SocketPath = dir
	srv, err := server.NewServer(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Run(ctx); err == nil || !strings.Contains(err.Error(), "is not a socket") {
		t.Errorf("Run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "precious")); err != nil {
		t.Error(err)
	}
}

func TestServer_NotConnected(t *testing.T) {
	c := NewClient(&options.Client{Common: options.Common{SocketPath: filepath.Join(t.TempDir(), "s")}})
	if _, err := c.Get(t.Context(), "k"); err == nil {
		t.Error("a client that is not connected read a secret")
	}
}
