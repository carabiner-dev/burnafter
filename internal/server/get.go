// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/chainguard-dev/clog"

	"github.com/carabiner-dev/burnafter/internal/common"
	"github.com/carabiner-dev/burnafter/internal/ipc"
)

// get returns a secret to the client whose binary has the hash, deriving the
// secret's encryption key and decrypting it.
func (s *Server) get(ctx context.Context, clientHash string, req *ipc.Request) (string, error) {
	clog.FromContext(ctx).Debugf("Get request for secret: %s", req.Name)

	// Retrieve the secret metadata
	s.secretsMu.Lock()
	metadata, exists := s.secrets[req.Name]
	if !exists {
		s.secretsMu.Unlock()
		return "", errors.New("secret not found")
	}

	now := time.Now()

	// Check if secret expired due to inactivity
	if time.Since(metadata.LastAccessed) > metadata.InactivityTTL {
		delete(s.secrets, req.Name)
		s.secretsMu.Unlock()
		// Also delete from storage backend
		_ = s.storage.Delete(ctx, req.Name) //nolint:errcheck
		return "", errors.New("secret has expired due to inactivity")
	}

	// Check if secret has expired due to absolute expiration
	if metadata.AbsoluteExpiresAt != nil && now.After(*metadata.AbsoluteExpiresAt) {
		delete(s.secrets, req.Name)
		s.secretsMu.Unlock()
		// Also delete from storage backend
		_ = s.storage.Delete(ctx, req.Name) //nolint:errcheck
		return "", errors.New("secret has expired (absolute deadline reached)")
	}

	// Update last accessed time
	metadata.LastAccessed = time.Now()
	s.secretsMu.Unlock()

	// Retrieve the actual secret from storage backend
	stored, err := s.storage.Get(ctx, req.Name)
	if err != nil {
		return "", fmt.Errorf("failed to retrieve secret from storage: %w", err)
	}

	// Verify that client binary hash matches
	if stored.ClientBinaryHash != clientHash {
		return "", errors.New("client binary hash mismatch - unauthorized")
	}

	// Derive the key again
	key, err := common.DeriveKey(clientHash, req.Nonce, s.sessionID, req.Name, stored.Salt)
	if err != nil {
		return "", fmt.Errorf("failed to derive key: %w", err)
	}
	defer common.ZeroBytes(key)

	// Decrypt the secret
	plaintext, err := common.Decrypt(stored.EncryptedData, key)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt secret: %w", err)
	}

	clog.FromContext(ctx).Debugf("Retrieved secret '%s'", req.Name)

	return plaintext, nil
}
