// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"github.com/carabiner-dev/burnafter/internal/common"
)

const (
	fallbackFileVersion = 2
	fallbackFilePrefix  = "burnafter-"
	fallbackHeaderSize  = 1 + gcmNonceSize + 8
	pbkdf2Iterations    = 100000
	aesKeySize          = 32 // AES-256
	gcmNonceSize        = 12
)

// fallbackSecretFile represents the structure of an encrypted secret file
// Format: [version:1][nonce:12][expiry:8][ciphertext+tag:variable]
//
// All that goes before the ciphertext is authenticated with it.
type fallbackSecretFile struct {
	header     []byte // All that goes before the ciphertext
	nonce      []byte // GCM nonce
	expiry     int64  // Unix timestamp when secret expires
	ciphertext []byte // Encrypted secret + GCM tag
}

// newFallbackHeader returns the header of a file with a new nonce.
func newFallbackHeader(expiry int64) ([]byte, error) {
	if expiry < 0 {
		return nil, fmt.Errorf("invalid expiry time: %d", expiry)
	}
	header := append([]byte{fallbackFileVersion}, randomBytes(gcmNonceSize)...)
	return binary.BigEndian.AppendUint64(header, uint64(expiry)), nil
}

// parseFallbackFile reads the structure of a file, which is not to be trusted
// until it is decrypted.
func parseFallbackFile(data []byte) (*fallbackSecretFile, error) {
	if len(data) < fallbackHeaderSize {
		return nil, fmt.Errorf("invalid file format: too small")
	}
	if data[0] != fallbackFileVersion {
		return nil, fmt.Errorf("unsupported file version: %d", data[0])
	}
	expiry := binary.BigEndian.Uint64(data[1+gcmNonceSize:])
	if expiry > math.MaxInt64 {
		return nil, fmt.Errorf("invalid expiry time in file")
	}
	return &fallbackSecretFile{
		header:     data[:fallbackHeaderSize],
		nonce:      data[1 : 1+gcmNonceSize],
		expiry:     int64(expiry),
		ciphertext: data[fallbackHeaderSize:],
	}, nil
}

// deriveKey generates an encryption key from client nonce, binary hash, and secret name
func (c *Client) deriveKey(secretName string) ([]byte, error) {
	// Get binary hash
	binaryHash, err := common.GetCurrentBinaryHash()
	if err != nil {
		return nil, fmt.Errorf("failed to get binary hash: %w", err)
	}

	// Create input for key derivation: nonce + binary hash + secret name
	input := []byte(c.options.Nonce + binaryHash + secretName)

	// Salt is hash of secret name for deterministic but unique per-secret salt
	saltInput := []byte(secretName)
	salt := sha256.Sum256(saltInput)

	// Derive key using PBKDF2
	key := pbkdf2.Key(input, salt[:], pbkdf2Iterations, aesKeySize, sha256.New)

	return key, nil
}

// fallbackDir returns the directory of the secret files, making it if needed:
// one that only the user can get into, so that nobody else puts files there or
// sees which there are.
//
// It is in the user's runtime directory if there is one. That is in memory,
// and the system removes it when the user logs out. Otherwise it is in the
// temporary directory, where it stays.
func fallbackDir() (string, error) {
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("burnafter-%d", os.Geteuid()))
	// Not the one of another user, which is what sudo may leave in there.
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(runtimeDir) && checkPrivate(runtimeDir) == nil {
		dir = filepath.Join(runtimeDir, "burnafter")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) { //nolint:gosec // it is the user's environment
		return "", fmt.Errorf("creating the directory of the secrets: %w", err)
	}
	if err := checkPrivate(dir); err != nil {
		return "", fmt.Errorf("not using the directory of the secrets: %w", err)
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

// getFallbackFilePath generates a deterministic file path for a secret
func (c *Client) getFallbackFilePath(secretName string) (string, error) {
	// Get binary hash
	binaryHash, err := common.GetCurrentBinaryHash()
	if err != nil {
		return "", fmt.Errorf("failed to get binary hash: %w", err)
	}

	dir, err := fallbackDir()
	if err != nil {
		return "", err
	}

	// Hash the secret name for the filename
	secretHash := sha256.Sum256([]byte(secretName))

	// Create filename: burnafter-{binary_hash[:16]}-{secret_hash[:16]}
	filename := fmt.Sprintf("%s%s-%x", fallbackFilePrefix, binaryHash[:16], secretHash[:16])

	return filepath.Join(dir, filename), nil
}

// newGCM builds an AES-256-GCM AEAD from a derived key.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}
	return gcm, nil
}

// secretGCM returns the cipher for the files of a secret.
func (c *Client) secretGCM(secretName string) (cipher.AEAD, error) {
	key, err := c.deriveKey(secretName)
	if err != nil {
		return nil, err
	}
	return newGCM(key)
}

// encryptSecret encrypts a secret and writes it to a file
func (c *Client) encryptSecret(secretName string, secret []byte, expiryTime time.Time) error {
	// Get file path
	filePath, err := c.getFallbackFilePath(secretName)
	if err != nil {
		return err
	}

	// Encrypt the secret, after the header it is bound to
	header, err := newFallbackHeader(expiryTime.Unix())
	if err != nil {
		return err
	}
	gcm, err := c.secretGCM(secretName)
	if err != nil {
		return err
	}
	buf := gcm.Seal(slices.Clone(header), header[1:1+gcmNonceSize], secret, header)

	// Write to temp file then rename (atomic)
	tmpFile, err := os.CreateTemp(filepath.Dir(filePath), ".burnafter-tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	if _, err := tmpFile.Write(buf); err != nil {
		tmpFile.Close()    //nolint:errcheck,gosec
		os.Remove(tmpPath) //nolint:errcheck,gosec
		return fmt.Errorf("failed to write file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath) //nolint:errcheck,gosec
		return fmt.Errorf("failed to close temp file: %w", err)
	}

	// Make file read/write for owner only
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		os.Remove(tmpPath) //nolint:errcheck,gosec
		return fmt.Errorf("failed to set permissions: %w", err)
	}

	// Atomic rename
	if err := os.Rename(tmpPath, filePath); err != nil {
		os.Remove(tmpPath) //nolint:errcheck,gosec
		return fmt.Errorf("failed to rename file: %w", err)
	}

	return nil
}

// decryptSecret reads and decrypts a secret from a file
func (c *Client) decryptSecret(secretName string) ([]byte, error) {
	// Get file path
	filePath, err := c.getFallbackFilePath(secretName)
	if err != nil {
		return nil, err
	}

	// Read file
	data, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("secret not found")
		}
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	file, err := parseFallbackFile(data)
	if err != nil {
		return nil, err
	}

	// Check if expired
	if time.Now().Unix() > file.expiry {
		// Delete expired file
		os.Remove(filePath) //nolint:errcheck,gosec
		return nil, fmt.Errorf("secret expired")
	}

	// Decrypt
	gcm, err := c.secretGCM(secretName)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, file.nonce, file.ciphertext, file.header)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}
	return plaintext, nil
}

// deleteFallbackSecret removes a secret file
func (c *Client) deleteFallbackSecret(secretName string) error {
	filePath, err := c.getFallbackFilePath(secretName)
	if err != nil {
		return err
	}

	if err := os.Remove(filePath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("secret not found")
		}
		return fmt.Errorf("failed to delete file: %w", err)
	}

	return nil
}

// cleanupExpiredFallbackFiles removes expired secret files, whichever program
// of the user stored them: a program that was updated does not find the ones of
// its previous version.
func (c *Client) cleanupExpiredFallbackFiles() error {
	dir, err := fallbackDir()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("failed to read the directory of the secrets: %w", err)
	}

	now := time.Now().Unix()
	for _, entry := range entries {
		// Skip if not a file of ours
		if !entry.Type().IsRegular() || !strings.HasPrefix(entry.Name(), fallbackFilePrefix) {
			continue
		}
		filePath := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(filePath)
		if err != nil {
			continue // Skip files we can't read
		}
		file, err := parseFallbackFile(data)
		if err != nil {
			continue // Skip files of another version
		}
		if now > file.expiry {
			os.Remove(filePath) //nolint:errcheck,gosec
		}
	}

	return nil
}

// useFallback returns true if we should use fallback storage instead of server
func (c *Client) useFallback() bool {
	return c.options.NoServer || c.serverStartFailed
}
