// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"errors"
	"fmt"

	"github.com/chainguard-dev/clog"
)

// Storage is where a client keeps the secrets.
type Storage string

const (
	// StorageNone is that of a client that has not been connected.
	StorageNone Storage = "none"
	// StorageMemory is the memory of the program, or the kernel's on its
	// behalf. It is used when options.InMemory is set.
	StorageMemory Storage = "memory"
	// StorageServer is the burnafter server.
	StorageServer Storage = "server"
	// StorageFiles is encrypted files, whose key the other programs of the
	// user can work out. It is used when options.NoServer is set or when the
	// server cannot be used (see FallbackReason).
	StorageFiles Storage = "files"
)

// errNoLauncher is why a client that was given no launcher uses files.
var errNoLauncher = errors.New("the client has no server launcher, see WithServerLauncher")

// Storage returns where the client keeps the secrets. Connect decides it.
func (c *Client) Storage() Storage {
	switch {
	case c.useMemory():
		return StorageMemory
	case c.useFallback():
		return StorageFiles
	case c.connected:
		return StorageServer
	default:
		return StorageNone
	}
}

// FallbackReason returns why the client uses files though it was not asked to,
// and nil if that is not so. To have Connect fail instead set
// options.NoFallbackMode.
func (c *Client) FallbackReason() error {
	return c.fallbackReason
}

// stepDown has the client use files, as the server cannot be used, or fails if
// that is not allowed.
func (c *Client) stepDown(ctx context.Context, reason error) error {
	c.serverStartFailed = true
	if c.options.NoFallbackMode {
		return fmt.Errorf("%w: %w", ErrServerStartFailed, reason)
	}
	c.fallbackReason = reason
	// Giving no launcher is how a program chooses to go without the server.
	if !errors.Is(reason, errNoLauncher) {
		clog.WarnContextf(ctx, "not using the burnafter server, secrets go to encrypted files: %v", reason)
	}
	return nil
}
