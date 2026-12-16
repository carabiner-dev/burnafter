// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// GetClientBinaryHash returns the SHA256 hash of the binary a process runs.
func GetClientBinaryHash(pid int32) (string, error) {
	file, err := openBinary(pid)
	if err != nil {
		return "", fmt.Errorf("opening the binary of process %d: %w", pid, err)
	}
	return hashBinary(file)
}

// GetCurrentBinaryHash returns the SHA256 hash of the binary of this process.
func GetCurrentBinaryHash() (string, error) {
	file, err := openCurrentBinary()
	if err != nil {
		return "", fmt.Errorf("opening the binary of this process: %w", err)
	}
	return hashBinary(file)
}

// hashBinary hashes a file and closes it.
func hashBinary(file *os.File) (string, error) {
	defer file.Close() //nolint:errcheck

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("hashing binary: %w", err)
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}
