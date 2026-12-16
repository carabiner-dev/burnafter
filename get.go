// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"fmt"
	"time"

	"github.com/carabiner-dev/burnafter/internal/ipc"
)

// Get retrieves a secret from the server or fallback encrypted file storage
func (c *Client) Get(ctx context.Context, name string) (string, error) {
	// In-memory mode reads from the ephemeral backend.
	if c.useMemory() {
		secret, err := c.getFromMemory(ctx, name)
		if err != nil {
			return "", err
		}
		return string(secret), nil
	}

	// Use fallback storage if server is not available
	if c.useFallback() {
		// Decrypt from file
		secret, err := c.decryptSecret(name)
		if err != nil {
			return "", err
		}

		// Cleanup expired files
		_ = c.cleanupExpiredFallbackFiles() //nolint:errcheck

		return string(secret), nil
	}

	// Server mode
	secret, err := c.call(ctx, 5*time.Second, &ipc.Request{
		Op:    ipc.OpGet,
		Name:  name,
		Nonce: c.options.Nonce,
	})
	if err != nil {
		return "", fmt.Errorf("getting secret: %w", err)
	}
	return secret, nil
}
