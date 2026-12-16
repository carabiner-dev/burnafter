// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package memkey encrypts with a random key that lives as long as the process,
// and is kept out of reach of whoever reads its memory where the system has a
// way to.
//
// The key is never given to the cipher, which makes a copy of its own that
// stays in the heap until something else is written over it. Each message is
// encrypted with a key derived for it alone: what is left of that one gives
// away the message, which was in the heap as well, and none of the others.
package memkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"runtime"
	"sync"
)

// NonceSize is the size of the nonce of a message.
const NonceSize = 12

// The key fills the first block that SHA-256 reads, and the nonce goes after
// it. A whole block is hashed from where it is, with no copy made.
const (
	keySize    = sha256.BlockSize
	bufferSize = keySize + NonceSize
)

// Key is a random key. It is safe for concurrent use.
type Key struct {
	mu sync.Mutex
	// buf is the key and room for a nonce. It is outside of the heap if hidden
	// and possibly if not.
	buf    []byte
	hidden bool
}

// New returns a key drawn at random.
func New() *Key {
	buf, hidden, release := allocate(bufferSize)
	// It cannot fail: crypto/rand ends the program when the system has no
	// randomness to give.
	_, _ = rand.Read(buf[:keySize])
	k := &Key{buf: buf, hidden: hidden}
	runtime.AddCleanup(k, func(buf []byte) {
		clear(buf)
		release()
	}, buf)
	return k
}

// Hidden says whether the system keeps the key from being read by other
// processes, debuggers and core dumps.
func (k *Key) Hidden() bool { return k.hidden }

// Seal encrypts a message, bound to some additional data, and returns the
// nonce drawn for it and the ciphertext.
func (k *Key) Seal(plaintext, additional []byte) (nonce, ciphertext []byte) {
	nonce = make([]byte, NonceSize)
	_, _ = rand.Read(nonce)
	return nonce, k.aead(nonce).Seal(nil, nonce, plaintext, additional)
}

// Open decrypts a message.
func (k *Key) Open(nonce, ciphertext, additional []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("the nonce has %d bytes, want %d", len(nonce), NonceSize)
	}
	return k.aead(nonce).Open(nil, nonce, ciphertext, additional)
}

// aead returns the cipher for the message with the nonce.
func (k *Key) aead(nonce []byte) cipher.AEAD {
	key := k.derive(nonce)
	defer clear(key[:])
	block, err := aes.NewCipher(key[:])
	if err == nil {
		var gcm cipher.AEAD
		if gcm, err = cipher.NewGCM(block); err == nil {
			return gcm
		}
	}
	// AES takes any key of this size and GCM any AES cipher.
	panic(fmt.Sprintf("burnafter: creating the in-memory cipher: %v", err))
}

// derive returns SHA-256(key | nonce). Both have a fixed size and the result
// is never shown, so it takes no more than a hash to derive a key.
//
// The state of the hash after reading the key is as good as the key, and it is
// left on the stack. It is written over after, and the stack made as large as
// that takes before: growing moves it, and leaves the old one as it was.
func (k *Key) derive(nonce []byte) [sha256.Size]byte {
	scrubStack()
	defer scrubStack()
	return k.hash(nonce)
}

//go:noinline
func (k *Key) hash(nonce []byte) [sha256.Size]byte {
	// The buffer is released when the key is collected, and not before this.
	defer runtime.KeepAlive(k)
	k.mu.Lock()
	defer k.mu.Unlock()
	copy(k.buf[keySize:], nonce)
	return sha256.Sum256(k.buf[:bufferSize])
}

// scrubStack writes over the stack below its caller, where the calls it makes
// put what they use.
//
//go:noinline
func scrubStack() {
	var b [4096]byte
	clear(b[:])
	runtime.KeepAlive(&b)
}
