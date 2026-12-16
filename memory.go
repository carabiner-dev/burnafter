// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/chainguard-dev/clog"

	"github.com/carabiner-dev/burnafter/secrets"
)

// memSecret is an encrypted secret held in an ephemeral backend. The plaintext
// is never stored: it is sealed with the client's random AES-256-GCM key, so
// neither the keyring payload nor the heap map exposes it.
type memSecret struct {
	nonce      []byte
	ciphertext []byte
	expiry     int64 // unix seconds
}

// secretStore is an ephemeral backend for in-memory mode. Implementations keep
// secrets only for the life of the process / session: the OS secure store
// (kernel keyring) where available, otherwise an in-process map.
type secretStore interface {
	put(ctx context.Context, name string, s memSecret) error
	get(ctx context.Context, name string) (memSecret, bool, error)
	del(ctx context.Context, name string)
	// forget removes the secrets of a client that is closing, which has no
	// context to give and is not to be cut short.
	forget(names []string)
}

// heapStore is an in-process, mutex-guarded map of encrypted secrets. It is the
// fallback when no OS secure store is available (e.g. a sandbox without keyctl,
// or a non-Linux host where the keyring isn't ephemeral).
type heapStore struct {
	mu sync.RWMutex
	m  map[string]memSecret
}

func newHeapStore() *heapStore { return &heapStore{m: make(map[string]memSecret)} }

func (h *heapStore) put(_ context.Context, name string, s memSecret) error {
	h.mu.Lock()
	h.m[name] = s
	h.mu.Unlock()
	return nil
}

func (h *heapStore) get(_ context.Context, name string) (memSecret, bool, error) {
	h.mu.RLock()
	s, ok := h.m[name]
	h.mu.RUnlock()
	return s, ok, nil
}

func (h *heapStore) del(_ context.Context, name string) {
	h.mu.Lock()
	delete(h.m, name)
	h.mu.Unlock()
}

func (h *heapStore) forget(names []string) {
	for _, name := range names {
		h.del(context.Background(), name)
	}
}

// keyringStore stores the (already encrypted) secret in an OS secure store via a
// secrets.Storage backend — on Linux this is the kernel keyring, so the bytes
// live in kernel memory rather than the process heap.
//
// The process keyring is shared by every client in the process and the
// description of a key is readable in /proc/keys, so an entry is filed under a
// salted hash of the secret's name: clients cannot overwrite each other's
// secrets, and the names stay out of sight.
//
// The kernel allows a user little room for keys (20 KB and 200 keys by
// default, unless it is root) and 32 KB for one. A secret it does not take
// goes to overflow, in the process heap and encrypted all the same.
type keyringStore struct {
	storage  secrets.Storage
	salt     []byte
	overflow *heapStore
}

func newKeyringStore(storage secrets.Storage) *keyringStore {
	return &keyringStore{storage: storage, salt: randomBytes(sha256.Size), overflow: newHeapStore()}
}

// id is what a secret is filed under in the keyring.
func (k *keyringStore) id(name string) string {
	mac := hmac.New(sha256.New, k.salt)
	mac.Write([]byte(name))
	return "burnafter:" + hex.EncodeToString(mac.Sum(nil))
}

func (k *keyringStore) put(ctx context.Context, name string, s memSecret) error {
	if err := k.storage.Store(ctx, k.id(name), &secrets.Payload{EncryptedData: marshalMemSecret(s)}); err != nil {
		clog.FromContext(ctx).Debugf("in-memory secrets: the keyring refused a secret, keeping it in the heap: %v", err)
		// Whatever the keyring had under the name is not the secret any more.
		_ = k.storage.Delete(ctx, k.id(name)) //nolint:errcheck // the overflow is read first
		return k.overflow.put(ctx, name, s)
	}
	k.overflow.del(ctx, name)
	return nil
}

func (k *keyringStore) get(ctx context.Context, name string) (memSecret, bool, error) {
	if s, ok, err := k.overflow.get(ctx, name); ok || err != nil {
		return s, ok, err
	}
	payload, err := k.storage.Get(ctx, k.id(name))
	if err != nil {
		// A retrieval failure (including "not found", which the kernel keyring
		// reports as an error) is surfaced to the caller, which treats it as a
		// cache miss and falls back to a fresh exchange.
		return memSecret{}, false, err
	}
	if payload == nil {
		return memSecret{}, false, nil
	}
	s, err := unmarshalMemSecret(payload.EncryptedData)
	if err != nil {
		return memSecret{}, false, err
	}
	return s, true, nil
}

func (k *keyringStore) del(ctx context.Context, name string) {
	k.overflow.del(ctx, name)
	_ = k.storage.Delete(ctx, k.id(name)) //nolint:errcheck // best-effort
}

func (k *keyringStore) forget(names []string) {
	for _, name := range names {
		k.del(context.Background(), name)
	}
}

// marshalMemSecret encodes [nonce | expiry | ciphertext] as opaque bytes for
// storage backends that hold a single blob per secret.
func marshalMemSecret(s memSecret) []byte {
	expiry := s.expiry
	if expiry < 0 {
		expiry = 0
	}
	buf := make([]byte, gcmNonceSize+8+len(s.ciphertext))
	copy(buf, s.nonce)
	binary.BigEndian.PutUint64(buf[gcmNonceSize:], uint64(expiry))
	copy(buf[gcmNonceSize+8:], s.ciphertext)
	return buf
}

func unmarshalMemSecret(b []byte) (memSecret, error) {
	if len(b) < gcmNonceSize+8 {
		return memSecret{}, fmt.Errorf("invalid in-memory secret blob: too small")
	}
	expiry := binary.BigEndian.Uint64(b[gcmNonceSize : gcmNonceSize+8])
	if expiry > math.MaxInt64 {
		return memSecret{}, fmt.Errorf("invalid expiry in in-memory secret blob")
	}
	nonce := make([]byte, gcmNonceSize)
	copy(nonce, b[:gcmNonceSize])
	ciphertext := make([]byte, len(b)-gcmNonceSize-8)
	copy(ciphertext, b[gcmNonceSize+8:])
	return memSecret{nonce: nonce, ciphertext: ciphertext, expiry: int64(expiry)}, nil
}

// useMemory reports whether the client stores secrets only ephemerally.
func (c *Client) useMemory() bool { return c.options.InMemory }

// randomBytes returns n bytes from the system's secure random source. It
// cannot fail: crypto/rand ends the program when the system has none to give.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// newMemAEAD returns the cipher of an in-memory client, over a key drawn at
// random and held only by the cipher.
//
// The other modes derive a key for every operation because the key has to be
// found again by another process. In memory nothing outlives the client, so
// there is nothing to find again: a random key cannot be worked out from the
// binary, the nonce and the name, which are no secrets, and it spares each
// read hashing the binary and stretching the result.
func newMemAEAD() cipher.AEAD {
	gcm, err := newGCM(randomBytes(aesKeySize))
	if err != nil {
		// AES takes any key of this size and GCM any AES cipher.
		panic(fmt.Sprintf("burnafter: creating the in-memory cipher: %v", err))
	}
	return gcm
}

// memAAD is what a sealed secret is bound to besides the key: its name and
// its expiry. All the secrets of a client share one key, so without it an
// entry could be passed off as another or have its expiry pushed back.
func memAAD(name string, expiry int64) []byte {
	return append(binary.BigEndian.AppendUint64(nil, uint64(expiry)), name...) //nolint:gosec // only the bits matter
}

// memSweepInterval is how often the expired secrets are looked for.
const memSweepInterval = time.Minute

// memIndex is the expiry (unix seconds) of every secret a client holds in
// memory, by name. Its lock is held for the whole of an operation, so the
// index and the backend always agree.
type memIndex struct {
	mu     sync.Mutex
	expiry map[string]int64
	swept  time.Time
}

// sweepMemory removes the expired secrets, at most once per interval unless
// forced. There is no goroutine to do it, so that a client that is never
// closed leaks nothing: storing and reading do. The index must be locked.
func (c *Client) sweepMemory(ctx context.Context, now time.Time, force bool) {
	if !force && now.Sub(c.memIndex.swept) < memSweepInterval {
		return
	}
	c.memIndex.swept = now
	for name, expiry := range c.memIndex.expiry {
		if now.Unix() > expiry {
			c.dropFromMemory(ctx, name)
		}
	}
}

// dropFromMemory removes a secret from the backend and the index, which must
// be locked.
func (c *Client) dropFromMemory(ctx context.Context, name string) {
	c.mem.del(ctx, name)
	delete(c.memIndex.expiry, name)
}

// forgetMemory removes every secret.
func (c *Client) forgetMemory() {
	c.memIndex.mu.Lock()
	defer c.memIndex.mu.Unlock()
	c.mem.forget(slices.Collect(maps.Keys(c.memIndex.expiry)))
	clear(c.memIndex.expiry)
}

// storeInMemory seals secret and writes it to the ephemeral backend, within
// the client's limits: a secret over MaxSecretSize is refused, and so is one
// more than MaxSecrets once the expired ones are gone. Storing under a name
// already held replaces the secret. A limit of zero is no limit.
func (c *Client) storeInMemory(ctx context.Context, name string, secret []byte, expiry time.Time) error {
	if limit := c.options.MaxSecretSize; limit > 0 && int64(len(secret)) > limit {
		return fmt.Errorf("secret size (%d bytes) exceeds maximum allowed size (%d bytes)", len(secret), limit)
	}

	c.memIndex.mu.Lock()
	defer c.memIndex.mu.Unlock()
	now := time.Now()
	c.sweepMemory(ctx, now, false)
	if _, held := c.memIndex.expiry[name]; !held && c.memoryFull() {
		c.sweepMemory(ctx, now, true)
		if c.memoryFull() {
			return fmt.Errorf("maximum number of secrets (%d) reached", c.options.MaxSecrets)
		}
	}

	// An expiry before 1970 is as past as any: the keyring blob holds no sign.
	at := max(expiry.Unix(), 0)
	nonce := randomBytes(gcmNonceSize)
	if err := c.mem.put(ctx, name, memSecret{
		nonce:      nonce,
		ciphertext: c.memAEAD.Seal(nil, nonce, secret, memAAD(name, at)),
		expiry:     at,
	}); err != nil {
		return err
	}
	if c.memIndex.expiry == nil {
		c.memIndex.expiry = map[string]int64{}
	}
	c.memIndex.expiry[name] = at
	return nil
}

// memoryFull says whether the client holds as many secrets as it may. The
// index must be locked.
func (c *Client) memoryFull() bool {
	return c.options.MaxSecrets > 0 && len(c.memIndex.expiry) >= c.options.MaxSecrets
}

// getFromMemory reads, expiry-checks, and decrypts a secret from the ephemeral
// backend.
func (c *Client) getFromMemory(ctx context.Context, name string) ([]byte, error) {
	c.memIndex.mu.Lock()
	defer c.memIndex.mu.Unlock()
	now := time.Now()
	c.sweepMemory(ctx, now, false)
	s, ok, err := c.mem.get(ctx, name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("secret not found")
	}
	if now.Unix() > s.expiry {
		c.dropFromMemory(ctx, name)
		return nil, fmt.Errorf("secret expired")
	}
	plaintext, err := c.memAEAD.Open(nil, s.nonce, s.ciphertext, memAAD(name, s.expiry))
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}
	return plaintext, nil
}

// deleteFromMemory removes a secret from the ephemeral backend.
func (c *Client) deleteFromMemory(ctx context.Context, name string) {
	c.memIndex.mu.Lock()
	defer c.memIndex.mu.Unlock()
	c.dropFromMemory(ctx, name)
}
