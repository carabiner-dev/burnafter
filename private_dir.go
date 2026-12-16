// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// privateDir returns the directory of the secret files and the server's socket,
// making it if needed: one that only the user can get into, so that nobody else
// puts anything there or sees what there is.
//
// It is in the user's runtime directory if there is one. That is in memory,
// and the system removes it when the user logs out. Otherwise it is in the
// temporary directory, where it stays.
func privateDir() (string, error) {
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("burnafter-%d", os.Geteuid()))
	// Not the one of another user, which is what sudo may leave in there.
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(runtimeDir) && checkPrivate(runtimeDir) == nil {
		dir = filepath.Join(runtimeDir, "burnafter")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) { //nolint:gosec // it is the user's environment
		return "", fmt.Errorf("creating the private directory: %w", err)
	}
	if err := checkPrivate(dir); err != nil {
		return "", fmt.Errorf("not using the private directory: %w", err)
	}
	return dir, nil
}

// checkPrivate fails unless the path is a directory, not a link to one, that
// belongs to the user and nobody else can use.
func checkPrivate(path string) error {
	info, err := os.Lstat(path) //nolint:gosec // it only looks
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot tell who owns %s", path)
	}
	if int64(stat.Uid) != int64(os.Geteuid()) {
		return fmt.Errorf("%s belongs to another user (uid %d)", path, stat.Uid)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s is open to other users (mode %04o)", path, perm)
	}
	return nil
}
