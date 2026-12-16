// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// readSecret reads a secret of at most limit bytes, so that it does not have
// to be in the arguments. From a terminal it asks for it and does not show
// what is typed.
func readSecret(in *os.File, prompt io.Writer, name string, limit int64) (string, error) {
	var secret string
	if fd := int(in.Fd()); term.IsTerminal(fd) {
		fmt.Fprintf(prompt, "Secret for %q: ", name) //nolint:errcheck // nothing to do about it
		data, err := term.ReadPassword(fd)
		fmt.Fprintln(prompt) //nolint:errcheck // same
		if err != nil {
			return "", fmt.Errorf("failed to read the secret: %w", err)
		}
		secret = string(data)
	} else {
		// With room for the end of the line, and to tell if there is more.
		data, err := io.ReadAll(io.LimitReader(in, limit+3))
		if err != nil {
			return "", fmt.Errorf("failed to read the secret: %w", err)
		}
		// Programs end what they print with a new line, which is not part of
		// the secret. Any other is.
		secret = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	}

	if secret == "" {
		return "", errors.New("the secret is empty")
	}
	if int64(len(secret)) > limit {
		return "", fmt.Errorf("the secret exceeds the maximum allowed size (%d bytes)", limit)
	}
	return secret, nil
}
