// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"fmt"
	"time"

	"github.com/carabiner-dev/burnafter/internal/ipc"
	"github.com/carabiner-dev/burnafter/options"
)

// storeExpiry computes a secret's absolute expiry time from the store options,
// falling back to the client's default TTL.
func (c *Client) storeExpiry(opts *options.Store) time.Time {
	switch {
	case opts.AbsoluteExpirationSeconds > 0:
		return time.Unix(opts.AbsoluteExpirationSeconds, 0)
	case opts.TtlSeconds > 0:
		return time.Now().Add(time.Duration(opts.TtlSeconds) * time.Second)
	default:
		return time.Now().Add(c.options.DefaultTTL)
	}
}

// Store stores a secret on the server or in fallback encrypted file storage
func (c *Client) Store(ctx context.Context, name, secret string, funcs ...options.StoreOptsFn) error {
	opts := &options.Store{}
	for _, f := range funcs {
		if err := f(opts); err != nil {
			return err
		}
	}

	// In-memory mode keeps the (encrypted) secret ephemeral.
	if c.useMemory() {
		return c.storeInMemory(ctx, name, []byte(secret), c.storeExpiry(opts))
	}

	// Use fallback storage if server is not available
	if c.useFallback() {
		// Encrypt and store to file
		if err := c.encryptSecret(name, []byte(secret), c.storeExpiry(opts)); err != nil {
			return fmt.Errorf("failed to store secret in fallback: %w", err)
		}

		// Cleanup expired files
		_ = c.cleanupExpiredFallbackFiles() //nolint:errcheck

		return nil
	}

	// Server mode
	if _, err := c.call(ctx, 5*time.Second, &ipc.Request{
		Op:                        ipc.OpStore,
		Name:                      name,
		Nonce:                     c.options.Nonce,
		Secret:                    secret,
		TTLSeconds:                opts.TtlSeconds,
		AbsoluteExpirationSeconds: opts.AbsoluteExpirationSeconds,
	}); err != nil {
		return fmt.Errorf("failed to store secret: %w", err)
	}

	return nil
}
