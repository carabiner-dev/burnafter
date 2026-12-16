// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/chainguard-dev/clog"

	"github.com/carabiner-dev/burnafter/internal/common"
	"github.com/carabiner-dev/burnafter/internal/ipc"
	"github.com/carabiner-dev/burnafter/internal/memkey"
	isecrets "github.com/carabiner-dev/burnafter/internal/secrets"
	"github.com/carabiner-dev/burnafter/options"
)

var ErrServerStartFailed = errors.New("server failed to start (and fallback mode is disabled)")

// ServerLauncher starts the burnafter server as a detached subprocess
// configured with the given options. The embedded-server implementation lives in
// the github.com/carabiner-dev/burnafter/embedded package (embedded.Launch);
// keeping it out of the core lets programs that only use the in-memory or
// encrypted-file modes avoid linking the multi-megabyte embedded server binary.
type ServerLauncher func(ctx context.Context, opts *options.Client) error

// Option configures a Client.
type Option func(*Client)

// WithServerLauncher enables embedded-server mode by supplying the launcher
// (typically embedded.Launch). Without it, a client falls back to file or
// in-memory storage instead of spawning a server.
func WithServerLauncher(l ServerLauncher) Option {
	return func(c *Client) { c.launcher = l }
}

// Client is the burnafter client.
//
// This is the library that applications use to spin up the embedded server
// used to store and retrieve secrets.
type Client struct {
	options           *options.Client
	connected         bool // Whether Connect found or started a server
	serverStartFailed bool // Track if server startup was attempted and failed

	// launcher starts the embedded server when set (see WithServerLauncher).
	// When nil, the client never spawns a server and uses the file/in-memory
	// fallback instead.
	launcher ServerLauncher

	// mem is the ephemeral backend used when options.InMemory is set: the OS
	// secure store (kernel keyring) when available, otherwise an in-process map.
	// Defaults to the heap store and may be upgraded to the keyring in Connect.
	mem secretStore

	// memKey encrypts what mem holds. It is random, made for this client and
	// kept nowhere else. Only set in in-memory mode.
	//
	// The other modes derive a key for every operation because another process
	// has to find it again. Nothing in memory outlives the client, so here
	// there is no need to make it out of what others can find out too.
	memKey *memkey.Key

	// memIndex is what mem holds, for the limits and the cleanup.
	memIndex memIndex
}

// NewClient creates a new client instance.
func NewClient(opts *options.Client, clientOpts ...Option) *Client {
	// If no socket path is specified, generate one based on the client binary
	// hash. In-memory mode has no socket and never reads the binary.
	if opts.SocketPath == "" && !opts.InMemory {
		opts.SocketPath = generateSocketPath()
	}

	c := &Client{
		options: opts,
		// Default ephemeral backend; Connect upgrades to the keyring when the
		// platform supports it.
		mem: newHeapStore(),
	}
	if opts.InMemory {
		c.memKey = memkey.New()
	}
	for _, o := range clientOpts {
		o(c)
	}
	return c
}

// maxSocketPath is the longest path that a socket may have on all systems: 104
// bytes on macOS and 108 on Linux, with a zero at the end.
const maxSocketPath = 103

// generateSocketPath creates a socket path based on the client binary's SHA256
// hash, in the user's private directory.
//
// When that cannot be it goes to /tmp under a name of the user's own. Somebody
// else may take it first there, and then the server is not used.
func generateSocketPath() string {
	hash, err := common.GetCurrentBinaryHash()
	if err != nil {
		// Fallback to a default path if we can't compute the hash
		return fmt.Sprintf("/tmp/burnafter-%d.sock", os.Geteuid())
	}

	// Use first 16 characters of hash for the socket name
	// This provides uniqueness while keeping the filename reasonable
	if dir, err := privateDir(); err == nil {
		if path := filepath.Join(dir, hash[:16]+".sock"); len(path) <= maxSocketPath {
			return path
		}
	}
	return fmt.Sprintf("/tmp/burnafter-%d-%s.sock", os.Geteuid(), hash[:16])
}

// Connect establishes the connection to the server.
// If the server is not running, this function spawns the
// forked process to start listening.
//
// If NoServer option is set or server startup fails, fallback mode is used. So
// it is when the server at the socket is run by another user, who would get to
// read the secrets.
func (c *Client) Connect(ctx context.Context) error {
	// In-memory mode keeps secrets ephemeral: no server, no files. Prefer the OS
	// secure store (kernel keyring) so secret bytes live in kernel memory rather
	// than the process heap; fall back to the encrypted heap map (set in
	// NewClient) when the keyring isn't available — e.g. a sandbox without
	// keyctl, or a non-Linux host where the keyring isn't ephemeral.
	if c.options.InMemory {
		if !c.memKey.Hidden() {
			clog.FromContext(ctx).Debug("in-memory secrets: the system cannot hide the key from who reads this process's memory")
		}
		if ks, err := isecrets.NewKeyringStorage(ctx); err == nil {
			c.mem = newKeyringStore(ks)
			clog.FromContext(ctx).Debug("in-memory secrets: using OS kernel keyring")
		} else {
			clog.FromContext(ctx).Debugf("in-memory secrets: keyring unavailable, using encrypted heap: %v", err)
		}
		return nil
	}

	// If NoServer option is set, skip server connection
	if c.options.NoServer {
		return nil
	}

	// If server startup already failed, skip trying again
	if c.serverStartFailed {
		if c.options.NoFallbackMode {
			return ErrServerStartFailed
		}
		return nil
	}

	// No launcher wired in: the embedded server isn't available (import the
	// github.com/carabiner-dev/burnafter/embedded package and pass
	// WithServerLauncher(embedded.Launch) to enable it). Use the file fallback
	// unless the caller requires the server.
	if c.launcher == nil {
		c.serverStartFailed = true
		if c.options.NoFallbackMode {
			return ErrServerStartFailed
		}
		return nil
	}

	// Check if server is already running
	err := c.probe(ctx)
	if err == nil {
		c.connected = true
		return nil
	}
	if errors.Is(err, ipc.ErrForeignPeer) {
		c.serverStartFailed = true
		if c.options.NoFallbackMode {
			return fmt.Errorf("%w: %w", ErrServerStartFailed, err)
		}
		clog.WarnContextf(ctx, "not using the burnafter server at %s, using fallback storage: %v", c.options.SocketPath, err)
		return nil
	}

	// Server is not running, start it
	if err := c.startServer(ctx); err != nil {
		// Starting the embedded server can fail in restricted environments
		// (e.g. sandboxes that block memfd_create or exec, such as some
		// containerized runtimes). By default this is not fatal: fall back to
		// encrypted file storage. Callers that require the server (and want a
		// hard failure instead of degrading) set NoFallbackMode.
		c.serverStartFailed = true
		if c.options.NoFallbackMode {
			return fmt.Errorf("%w: %w", ErrServerStartFailed, err)
		}
		clog.WarnContextf(ctx, "could not start burnafter server, using fallback storage: %v", err)
		return nil
	}

	// Wait for the server to be ready
	for range 10 {
		time.Sleep(100 * time.Millisecond)
		if c.IsServerRunning(ctx) {
			c.connected = true
			return nil
		}
	}

	// Server failed to start, mark as failed and use fallback
	c.serverStartFailed = true
	if c.options.NoFallbackMode {
		return ErrServerStartFailed
	}
	return nil
}

// IsServerRunning checks if a server of the user running the client is
// listening at the socket.
func (c *Client) IsServerRunning(ctx context.Context) bool {
	return c.probe(ctx) == nil
}

// probe connects to the server and hangs up.
func (c *Client) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	conn, err := ipc.Dial(ctx, c.options.SocketPath)
	if err != nil {
		return err
	}
	conn.Close() //nolint:errcheck,gosec
	return nil
}

// call sends a request to the server and returns the secret it answers with.
func (c *Client) call(ctx context.Context, timeout time.Duration, req *ipc.Request) (string, error) {
	if !c.connected {
		return "", fmt.Errorf("not connected to server")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return ipc.Call(ctx, c.options.SocketPath, req)
}

// startServer starts the embedded server through the configured launcher.
// Connect guarantees c.launcher is non-nil before calling this.
func (c *Client) startServer(ctx context.Context) error {
	return c.launcher(ctx, c.options)
}

// Ping checks if the server is alive
func (c *Client) Ping(ctx context.Context) error {
	// In fallback mode, always return success
	if c.useFallback() {
		return nil
	}

	// Server mode
	if _, err := c.call(ctx, 2*time.Second, &ipc.Request{Op: ipc.OpPing}); err != nil {
		return fmt.Errorf("pinging server: %w", err)
	}

	return nil
}

// Close ends the use of the server, which keeps running. In in-memory mode it
// forgets every secret the client holds.
func (c *Client) Close() error {
	if c.useMemory() {
		c.forgetMemory()
		return nil
	}
	c.connected = false
	return nil
}
