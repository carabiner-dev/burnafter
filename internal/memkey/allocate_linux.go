// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package memkey

import (
	"os"

	"golang.org/x/sys/unix"
)

// allocate returns memory outside of the heap and what gives it back.
//
// It is hidden if the kernel has memfd_secret (Linux 5.14, on by default since
// 6.5): nobody but this process can read it, not even the kernel on behalf of
// another. If it does not, or the process may lock no more memory, it is at
// least left out of core dumps and, if allowed, of swap.
func allocate(size int) (buf []byte, hidden bool, release func()) {
	size = (size + os.Getpagesize() - 1) / os.Getpagesize() * os.Getpagesize()
	buf, err := secretMemory(size)
	hidden = err == nil
	if !hidden {
		buf, err = unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			return make([]byte, size), false, func() {}
		}
		_ = unix.Madvise(buf, unix.MADV_DONTDUMP) //nolint:errcheck // best effort
		_ = unix.Mlock(buf)                       //nolint:errcheck // same
	}
	return buf, hidden, func() { _ = unix.Munmap(buf) } //nolint:errcheck // nothing to do about it
}

// secretMemory returns memory that only this process can read.
func secretMemory(size int) ([]byte, error) {
	fd, err := unix.MemfdSecret(unix.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd) //nolint:errcheck // the mapping outlives it
	if err := unix.Ftruncate(fd, int64(size)); err != nil {
		return nil, err
	}
	buf, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	if err := touch(buf); err != nil {
		_ = unix.Munmap(buf) //nolint:errcheck // nothing to do about it
		return nil, err
	}
	return buf, nil
}

// touch makes sure that memory can be used. The kernel may only find that the
// process can have no more of it when it is first written to, and end the
// process for it. When it is the kernel that writes it returns an error, and
// once written to the memory is there to stay.
func touch(buf []byte) error {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(pipe[0]) //nolint:errcheck // nothing to do about it
	defer unix.Close(pipe[1]) //nolint:errcheck // same
	for at := 0; at < len(buf); at += os.Getpagesize() {
		if _, err := unix.Write(pipe[1], []byte{0}); err != nil {
			return err
		}
		if _, err := unix.Read(pipe[0], buf[at:at+1]); err != nil {
			return err
		}
	}
	return nil
}
