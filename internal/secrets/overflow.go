// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"sync"

	"github.com/chainguard-dev/clog"

	"github.com/carabiner-dev/burnafter/secrets"
)

// Ensure the driver implements the storage interface
var _ secrets.Storage = &OverflowStorage{}

// OverflowStorage keeps secrets in a storage and those it does not take in
// the memory of the process.
//
// It is meant for the kernel keyring, which takes 32 KB a secret and, unless
// the user is root, 20 KB and 200 secrets in all by default. In a container
// it may well be there and take none. The secrets are encrypted before they
// get here, so they are in memory too.
type OverflowStorage struct {
	// mu is held for the whole of an operation: a secret is in one of the two.
	mu       sync.Mutex
	storage  secrets.Storage
	overflow *MemoryStorage
}

// NewOverflowStorage returns a storage that keeps in memory what the one it is
// given does not take.
func NewOverflowStorage(storage secrets.Storage) *OverflowStorage {
	return &OverflowStorage{storage: storage, overflow: NewMemoryStorage()}
}

// Store persists a secret, replacing the one with the same id.
func (o *OverflowStorage) Store(ctx context.Context, id string, secret *secrets.Payload) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if err := o.storage.Store(ctx, id, secret); err != nil {
		clog.FromContext(ctx).Debugf("Keeping a secret in memory, the storage did not take it: %v", err)
		// If it still has the secret this one replaces, it is not to be read.
		_ = o.storage.Delete(ctx, id) //nolint:errcheck // the overflow is read first
		return o.overflow.Store(ctx, id, secret)
	}
	return o.overflow.Delete(ctx, id)
}

// Get retrieves a secret by its id.
func (o *OverflowStorage) Get(ctx context.Context, id string) (*secrets.Payload, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if secret, err := o.overflow.Get(ctx, id); err == nil {
		return secret, nil
	}
	return o.storage.Get(ctx, id)
}

// Delete removes a secret by its id.
func (o *OverflowStorage) Delete(ctx context.Context, id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if err := o.overflow.Delete(ctx, id); err != nil {
		return err
	}
	return o.storage.Delete(ctx, id)
}
