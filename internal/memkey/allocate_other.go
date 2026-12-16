// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package memkey

// allocate returns memory from the heap: there is no way to hide it.
func allocate(size int) (buf []byte, hidden bool, release func()) {
	return make([]byte, size), false, func() {}
}
