// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/carabiner-dev/burnafter/options"
	"github.com/carabiner-dev/burnafter/secrets"
)

// testNonce is the key-derivation nonce shared by the package's tests.
const testNonce = "test-nonce"

// fakeStorage is an in-process secrets.Storage used to exercise the keyring
// code path on any platform (the real kernel keyring is Linux-only).
type fakeStorage struct {
	m map[string]*secrets.Payload
	// full has it refuse every secret, as a keyring out of quota does.
	full bool
}

func newFakeStorage() *fakeStorage { return &fakeStorage{m: map[string]*secrets.Payload{}} }

func (f *fakeStorage) Store(_ context.Context, name string, p *secrets.Payload) error {
	if f.full {
		return errors.New("disk quota exceeded")
	}
	f.m[name] = p
	return nil
}

func (f *fakeStorage) Get(_ context.Context, name string) (*secrets.Payload, error) {
	p, ok := f.m[name]
	if !ok {
		return nil, fmt.Errorf("not found")
	}
	return p, nil
}

func (f *fakeStorage) Delete(_ context.Context, name string) error {
	delete(f.m, name)
	return nil
}

func newInMemoryClient() *Client {
	opts := *options.DefaultClient
	opts.InMemory = true
	opts.Nonce = testNonce
	return NewClient(&opts)
}

func TestInMemory_StoreGetDelete(t *testing.T) {
	ctx := context.Background()
	c := newInMemoryClient()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	if err := c.Store(ctx, "k", "v", options.WithTTL(3600)); err != nil {
		t.Fatalf("Store: %v", err)
	}

	got, err := c.Get(ctx, "k")
	if err != nil || got != "v" {
		t.Fatalf("Get = (%q, %v), want (v, nil)", got, err)
	}

	// The value is held encrypted, not as plaintext. On hosts without a kernel
	// keyring (e.g. macOS) the backend is the heap store, so we can inspect it.
	if hs, ok := c.mem.(*heapStore); ok {
		hs.mu.RLock()
		stored := hs.m["k"]
		hs.mu.RUnlock()
		if len(stored.ciphertext) == 0 || string(stored.ciphertext) == "v" {
			t.Fatalf("expected ciphertext in memory, got %q", stored.ciphertext)
		}
	}

	if err := c.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.Get(ctx, "k"); err == nil {
		t.Fatalf("expected miss after delete")
	}
}

func TestInMemory_Expiry(t *testing.T) {
	ctx := context.Background()
	c := newInMemoryClient()

	// Store with an absolute expiry in the past: a get must report it gone.
	past := time.Now().Add(-time.Minute).Unix()
	if err := c.Store(ctx, "k", "v", options.WithAbsoluteExpiration(past)); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, err := c.Get(ctx, "k"); err == nil {
		t.Fatalf("expected expired secret to be reported as not found")
	}
}

func TestMarshalMemSecret_RoundTrip(t *testing.T) {
	in := memSecret{
		nonce:      bytes.Repeat([]byte{0xab}, gcmNonceSize),
		ciphertext: []byte("encrypted-bytes"),
		expiry:     1893456000, // 2030-01-01
	}
	out, err := unmarshalMemSecret(marshalMemSecret(in))
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !bytes.Equal(out.nonce, in.nonce) || !bytes.Equal(out.ciphertext, in.ciphertext) || out.expiry != in.expiry {
		t.Fatalf("round-trip mismatch: got %+v want %+v", out, in)
	}

	if _, err := unmarshalMemSecret([]byte("short")); err == nil {
		t.Fatalf("expected error on truncated blob")
	}
}

// TestInMemory_KeyringBackend exercises the keyring code path cross-platform by
// forcing a keyringStore over a fake secrets.Storage.
func TestInMemory_KeyringBackend(t *testing.T) {
	ctx := context.Background()
	c := newInMemoryClient()
	storage := newFakeStorage()
	c.mem = newKeyringStore(storage)

	if err := c.Store(ctx, "k", "v", options.WithTTL(3600)); err != nil {
		t.Fatalf("Store: %v", err)
	}
	got, err := c.Get(ctx, "k")
	if err != nil || got != "v" {
		t.Fatalf("Get = (%q, %v), want (v, nil)", got, err)
	}
	// The description of a kernel key can be read by others: not the name.
	for id := range storage.m {
		if id == "k" || id != c.mem.(*keyringStore).id("k") { //nolint:errcheck,forcetypeassert // set above
			t.Errorf("filed under %q", id)
		}
	}

	// Another client of the process shares the keyring, and neither sees nor
	// replaces this one's secrets.
	other := newInMemoryClient()
	other.mem = newKeyringStore(storage)
	if _, err := other.Get(ctx, "k"); err == nil {
		t.Error("another client read the secret")
	}
	if err := other.Store(ctx, "k", "theirs", options.WithTTL(3600)); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if got, err := c.Get(ctx, "k"); err != nil || got != "v" {
		t.Errorf("after another client's store, Get = (%q, %v), want (v, nil)", got, err)
	}

	if err := c.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.Get(ctx, "k"); err == nil {
		t.Fatalf("expected miss after delete")
	}
}

// An entry opens only with its client's key, under its own name and with the
// expiry it was stored with.
func TestInMemory_SecretIsBoundToItsEntry(t *testing.T) {
	ctx := context.Background()
	c, other := newInMemoryClient(), newInMemoryClient()
	store := newHeapStore()
	c.mem, other.mem = store, store
	if err := c.Store(ctx, "k", "v", options.WithTTL(3600)); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, err := other.Get(ctx, "k"); err == nil {
		t.Error("a client with another key read the secret")
	}

	store.m["renamed"] = store.m["k"]
	if _, err := c.Get(ctx, "renamed"); err == nil {
		t.Error("the secret opened under another name")
	}

	extended := store.m["k"]
	extended.expiry += 3600
	store.m["k"] = extended
	if _, err := c.Get(ctx, "k"); err == nil {
		t.Error("the secret opened with its expiry pushed back")
	}
}

// A client holds no more secrets than it may, and none over the size.
func TestInMemory_Limits(t *testing.T) {
	ctx := context.Background()
	c := newInMemoryClient()
	c.options.MaxSecrets, c.options.MaxSecretSize = 2, 4

	if err := c.Store(ctx, "big", "12345", options.WithTTL(60)); err == nil {
		t.Error("a secret over the size was stored")
	}
	for _, name := range []string{"a", "b"} {
		if err := c.Store(ctx, name, "1234", options.WithTTL(60)); err != nil {
			t.Fatalf("Store %s: %v", name, err)
		}
	}
	if err := c.Store(ctx, "c", "v", options.WithTTL(60)); err == nil {
		t.Error("a third secret was stored, the limit being two")
	}
	if err := c.Store(ctx, "a", "new", options.WithTTL(60)); err != nil {
		t.Errorf("replacing a secret at the limit: %v", err)
	}

	// An expired secret takes no room, even just after a sweep.
	if err := c.Store(ctx, "b", "v", options.WithAbsoluteExpiration(time.Now().Add(-time.Minute).Unix())); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := c.Store(ctx, "c", "v", options.WithTTL(60)); err != nil {
		t.Errorf("with an expired secret to make room: %v", err)
	}

	if err := c.Delete(ctx, "a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := c.Store(ctx, "d", "v", options.WithTTL(60)); err != nil {
		t.Errorf("with room made by a delete: %v", err)
	}

	// No limit is set by leaving it at zero.
	c.options.MaxSecrets, c.options.MaxSecretSize = 0, 0
	if err := c.Store(ctx, "big", "12345", options.WithTTL(60)); err != nil {
		t.Errorf("with no limits: %v", err)
	}
}

// Expired secrets are removed though nobody asks for them, and closing the
// client removes the rest.
func TestInMemory_ForgetsWhatItHolds(t *testing.T) {
	ctx := context.Background()
	c := newInMemoryClient()
	store := newHeapStore()
	c.mem = store
	if err := c.Store(ctx, "old", "v", options.WithAbsoluteExpiration(time.Now().Add(-time.Minute).Unix())); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := c.Store(ctx, "k", "v", options.WithTTL(60)); err != nil {
		t.Fatalf("Store: %v", err)
	}

	c.memIndex.swept = time.Now().Add(-2 * memSweepInterval)
	if _, err := c.Get(ctx, "k"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, ok := store.m["old"]; ok || len(store.m) != 1 {
		t.Errorf("held after a sweep: %d secrets, the expired one among them: %v", len(store.m), ok)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(store.m) != 0 {
		t.Errorf("%d secrets are held after Close", len(store.m))
	}
}

// A secret the keyring does not take is kept in the heap, and the one it
// replaces is never read again.
func TestInMemory_KeyringFull(t *testing.T) {
	ctx := context.Background()
	c := newInMemoryClient()
	storage := newFakeStorage()
	c.mem = newKeyringStore(storage)
	check := func(value string, inKeyring int) {
		t.Helper()
		if err := c.Store(ctx, "k", value, options.WithTTL(60)); err != nil {
			t.Fatalf("Store: %v", err)
		}
		if got, err := c.Get(ctx, "k"); err != nil || got != value {
			t.Errorf("Get = (%q, %v), want %q", got, err, value)
		}
		if len(storage.m) != inKeyring {
			t.Errorf("%d secrets in the keyring, want %d", len(storage.m), inKeyring)
		}
	}
	check("first", 1)
	storage.full = true
	check("second", 0)
	storage.full = false
	check("third", 1)

	storage.full = true
	check("fourth", 0)
	if err := c.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.Get(ctx, "k"); err == nil {
		t.Error("the secret is still there after its delete")
	}

	// Closing empties both.
	if err := c.Store(ctx, "in-heap", "v", options.WithTTL(60)); err != nil {
		t.Fatalf("Store: %v", err)
	}
	storage.full = false
	check("fifth", 1)
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(storage.m) != 0 {
		t.Errorf("%d secrets are in the keyring after Close", len(storage.m))
	}
	if _, ok, _ := c.mem.get(ctx, "in-heap"); ok { //nolint:errcheck // not found is one
		t.Error("a secret is in the heap after Close")
	}
}

func BenchmarkInMemory_Get(b *testing.B) {
	ctx := context.Background()
	c := newInMemoryClient()
	if err := c.Store(ctx, "k", "v", options.WithTTL(3600)); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := c.Get(ctx, "k"); err != nil {
			b.Fatal(err)
		}
	}
}
