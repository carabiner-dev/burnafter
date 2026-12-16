// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSecret(t *testing.T) {
	for name, tc := range map[string]struct{ in, want, err string }{
		"as is":              {"a secret", "a secret", ""},
		"with a new line":    {"secret\n", "secret", ""},
		"with one of DOS":    {"secret\r\n", "secret", ""},
		"only the last goes": {"-- key --\nabc\n\n", "-- key --\nabc\n", ""},
		"spaces stay":        {"  secret \n", "  secret ", ""},
		"at the limit":       {strings.Repeat("x", 20) + "\r\n", strings.Repeat("x", 20), ""},
		"over the limit":     {strings.Repeat("x", 21), "", "maximum allowed size"},
		"well over it":       {strings.Repeat("x", 200), "", "maximum allowed size"},
		"nothing":            {"", "", "empty"},
		"an empty line":      {"\n", "", "empty"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "in")
			if err := os.WriteFile(path, []byte(tc.in), 0o600); err != nil {
				t.Fatal(err)
			}
			in, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close() //nolint:errcheck

			var prompt bytes.Buffer
			got, err := readSecret(in, &prompt, "name", 20)
			if got != tc.want || (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Errorf("got (%q, %v), want (%q, %q)", got, err, tc.want, tc.err)
			}
			if prompt.Len() != 0 {
				t.Errorf("it asked with no one to answer: %q", prompt.String())
			}
		})
	}
}
