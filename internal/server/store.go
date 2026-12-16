// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"time"

	"github.com/chainguard-dev/clog"

	"github.com/carabiner-dev/burnafter/internal/common"
	"github.com/carabiner-dev/burnafter/internal/ipc"
	"github.com/carabiner-dev/burnafter/secrets"
)

// store saves a secret for the client whose binary has the hash. It handles
// deriving the key, encrypting the secret and storing it along with the
// required metadata.
func (s *Server) store(ctx context.Context, clientHash string, req *ipc.Request) error {
	clog.FromContext(ctx).Debugf("Store request for secret: %s", req.Name)

	// Debug the hash value
	clog.FromContext(ctx).Debugf("Client binary hash: %s", clientHash)

	// Check secret size limit
	secretSize := int64(len(req.Secret))
	if secretSize > s.options.MaxSecretSize {
		return fmt.Errorf("secret size (%d bytes) exceeds maximum allowed size (%d bytes)", secretSize, s.options.MaxSecretSize)
	}

	// Check maximum number of secrets limit (only if storing a new secret)
	s.secretsMu.RLock()
	_, exists := s.secrets[req.Name]
	currentCount := len(s.secrets)
	s.secretsMu.RUnlock()

	if !exists && currentCount >= s.options.MaxSecrets {
		return fmt.Errorf("maximum number of secrets (%d) reached", s.options.MaxSecrets)
	}

	// Generate salt for this secret
	salt, err := common.GenerateSalt()
	if err != nil {
		return fmt.Errorf("failed to generate salt: %w", err)
	}

	// Derive the encryption key from the client hash, the client nonce, our
	// session ID and the secret name (plus the salt)
	key, err := common.DeriveKey(clientHash, req.Nonce, s.sessionID, req.Name, salt)
	if err != nil {
		return fmt.Errorf("failed to derive key: %w", err)
	}
	// Wipe out the key from memory when we are done
	defer common.ZeroBytes(key)

	// Encrypt the secret
	encrypted, err := common.Encrypt(req.Secret, key)
	if err != nil {
		return fmt.Errorf("failed to encrypt secret: %w", err)
	}

	// Calculate inactivity TTL
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl == 0 {
		ttl = s.options.DefaultTTL
	}

	// Calculate optional absolute expiration
	var absoluteExpiresAt *time.Time
	if req.AbsoluteExpirationSeconds > 0 {
		t := time.Now().Add(time.Duration(req.AbsoluteExpirationSeconds) * time.Second)
		absoluteExpiresAt = &t
	}

	// Create the stored secret with encrypted data
	stored := &secrets.Payload{
		EncryptedData:    encrypted,
		Salt:             salt,
		ClientBinaryHash: clientHash,
	}

	// Store the encrypted secret in the storage backend
	if err := s.storage.Store(ctx, req.Name, stored); err != nil {
		return fmt.Errorf("failed to store secret in backend: %w", err)
	}

	// Store only metadata in server memory for lifecycle management
	now := time.Now()
	s.secretsMu.Lock()
	s.secrets[req.Name] = &secrets.Metadata{
		Name:              req.Name,
		InactivityTTL:     ttl,
		AbsoluteExpiresAt: absoluteExpiresAt,
		LastAccessed:      now,
	}
	s.secretsMu.Unlock()

	if absoluteExpiresAt != nil {
		clog.FromContext(ctx).Debugf("Stored secret '%s', inactivity TTL: %v, absolute expiration: %s",
			req.Name, ttl, absoluteExpiresAt.Format(time.RFC3339))
	} else {
		clog.FromContext(ctx).Debugf("Stored secret '%s', inactivity TTL: %v (no absolute expiration)",
			req.Name, ttl)
	}

	return nil
}
