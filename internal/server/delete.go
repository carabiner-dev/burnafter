// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/chainguard-dev/clog"

	"github.com/carabiner-dev/burnafter/internal/ipc"
)

// remove deletes a secret for the client whose binary has the hash, which has
// to be the one that stored it.
func (s *Server) remove(ctx context.Context, clientHash string, req *ipc.Request) error {
	clog.FromContext(ctx).Debugf("Delete request for secret: %s", req.Name)

	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	if _, exists := s.secrets[req.Name]; !exists {
		return errors.New("secret not found")
	}
	stored, err := s.storage.Get(ctx, req.Name)
	if err != nil {
		return fmt.Errorf("failed to retrieve secret from storage: %w", err)
	}
	if stored.ClientBinaryHash != clientHash {
		return errors.New("client binary hash mismatch - unauthorized")
	}
	if err := s.storage.Delete(ctx, req.Name); err != nil {
		return fmt.Errorf("failed to delete secret from storage: %w", err)
	}
	delete(s.secrets, req.Name)
	return nil
}
