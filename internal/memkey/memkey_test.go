// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package memkey

import (
	"bytes"
	"runtime"
	"sync"
	"testing"
)

func TestKey_SealOpen(t *testing.T) {
	k := New()
	for _, message := range []string{"", "secret", string(make([]byte, 100_000))} {
		nonce, ciphertext := k.Seal([]byte(message), []byte("name"))
		got, err := k.Open(nonce, ciphertext, []byte("name"))
		if err != nil || string(got) != message {
			t.Errorf("Open = (%.10q, %v), want %.10q", got, err, message)
		}
		if _, err := k.Open(nonce, ciphertext, []byte("another")); err == nil {
			t.Error("opened with other additional data")
		}
		if _, err := New().Open(nonce, ciphertext, []byte("name")); err == nil {
			t.Error("opened with another key")
		}
		if _, err := k.Open(nonce[1:], ciphertext, []byte("name")); err == nil {
			t.Error("opened with a short nonce")
		}
		nonce[0] ^= 1
		if _, err := k.Open(nonce, ciphertext, []byte("name")); err == nil {
			t.Error("opened with another nonce")
		}
	}
}

// The memory of a key is not given back while it is being used, though
// nothing else refers to it.
func TestKey_CollectedOnlyAfterUse(t *testing.T) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				nonce, ciphertext := New().Seal([]byte("secret"), nil)
				if bytes.Contains(ciphertext, []byte("secret")) || len(nonce) != NonceSize {
					t.Error("not encrypted")
				}
				runtime.GC()
			}
		})
	}
	wg.Wait()
}

func BenchmarkKey_Open(b *testing.B) {
	k := New()
	nonce, ciphertext := k.Seal([]byte("secret"), nil)
	for b.Loop() {
		if _, err := k.Open(nonce, ciphertext, nil); err != nil {
			b.Fatal(err)
		}
	}
}
