// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"errors"
	"testing"

	"github.com/carabiner-dev/burnafter/secrets"
)

// fullStorage is a storage that can be told to take nothing more.
type fullStorage struct {
	*MemoryStorage
	full bool
}

func (f *fullStorage) Store(ctx context.Context, id string, secret *secrets.Payload) error {
	if f.full {
		return errors.New("disk quota exceeded")
	}
	return f.MemoryStorage.Store(ctx, id, secret)
}

// A secret is only where it was last stored, and it is what is read.
func TestOverflowStorage(t *testing.T) {
	ctx := t.Context()
	storage := &fullStorage{MemoryStorage: NewMemoryStorage()}
	o := NewOverflowStorage(storage)
	for _, step := range []struct {
		value string
		full  bool
	}{
		{"first", false}, {"second", true}, {"third", true}, {"fourth", false}, {"fifth", true},
	} {
		storage.full = step.full
		if err := o.Store(ctx, "k", &secrets.Payload{EncryptedData: []byte(step.value)}); err != nil {
			t.Fatalf("storing the %s: %v", step.value, err)
		}
		got, err := o.Get(ctx, "k")
		if err != nil || string(got.EncryptedData) != step.value {
			t.Errorf("after storing the %s, Get = (%v, %v)", step.value, got, err)
		}
		inStorage, inMemory := len(storage.data), len(o.overflow.data)
		if inStorage+inMemory != 1 || (inMemory == 1) != step.full {
			t.Errorf("the %s: %d in the storage and %d in memory", step.value, inStorage, inMemory)
		}
	}

	if err := o.Delete(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Get(ctx, "k"); err == nil {
		t.Error("the secret is still there after its delete")
	}
}
