// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"fmt"
	"time"

	"github.com/carabiner-dev/burnafter/internal/ipc"
)

// Delete removes a secret before it expires. In the server and file modes it
// fails if there is none with the name.
func (c *Client) Delete(ctx context.Context, name string) error {
	// In-memory mode removes from the ephemeral backend.
	if c.useMemory() {
		c.deleteFromMemory(ctx, name)
		return nil
	}

	// Use fallback storage if server is not available
	if c.useFallback() {
		// Delete from file
		if err := c.deleteFallbackSecret(name); err != nil {
			return err
		}

		// Cleanup expired files
		_ = c.cleanupExpiredFallbackFiles() //nolint:errcheck

		return nil
	}

	// Server mode
	if _, err := c.call(ctx, 5*time.Second, &ipc.Request{
		Op:    ipc.OpDelete,
		Name:  name,
		Nonce: c.options.Nonce,
	}); err != nil {
		return fmt.Errorf("deleting secret: %w", err)
	}
	return nil
}
