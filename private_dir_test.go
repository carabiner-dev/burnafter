// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carabiner-dev/burnafter/options"
)

// TestMain keeps the files of the tests away from those of the user.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "burnafter-test-") // private
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("XDG_RUNTIME_DIR", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir) //nolint:errcheck,gosec
	os.Exit(code)
}

// The files go to the runtime directory if it is the user's alone, and to one
// made for them in the temporary directory if not.
func TestPrivateDir(t *testing.T) {
	private, open := t.TempDir(), t.TempDir()
	if err := os.Chmod(private, 0o700); err != nil { //nolint:gosec // it is a directory
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil { //nolint:gosec // that is the point
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	inTmp := filepath.Join(tmp, fmt.Sprintf("burnafter-%d", os.Geteuid()))

	for name, tc := range map[string]struct{ runtimeDir, want string }{
		"private":  {private, filepath.Join(private, "burnafter")},
		"open":     {open, inTmp},
		"a link":   {link, inTmp},
		"missing":  {filepath.Join(private, "missing"), inTmp},
		"relative": {"relative", inTmp},
		"unset":    {"", inTmp},
	} {
		t.Setenv("XDG_RUNTIME_DIR", tc.runtimeDir)
		got, err := privateDir()
		if err != nil || got != tc.want {
			t.Errorf("%s: (%q, %v), want %q", name, got, err, tc.want)
			continue
		}
		if err := checkPrivate(got); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The server's socket goes to the same directory. Without one, or if the path
// is too long for a socket, it has a name of the user's own.
func TestGenerateSocketPath(t *testing.T) {
	private, tmp := t.TempDir(), t.TempDir()
	if err := os.Chmod(private, 0o700); err != nil { //nolint:gosec // it is a directory
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", private)
	if got := generateSocketPath(); len(got) <= maxSocketPath && filepath.Dir(got) != filepath.Join(private, "burnafter") {
		t.Errorf("got %s, want it in %s", got, private)
	}

	inTmp := fmt.Sprintf("/tmp/burnafter-%d-", os.Geteuid())
	long := filepath.Join(private, strings.Repeat("x", maxSocketPath))
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", long)
	if got := generateSocketPath(); !strings.HasPrefix(got, inTmp) {
		t.Errorf("with a long path, got %s", got)
	}

	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", tmp)
	if err := os.WriteFile(filepath.Join(tmp, fmt.Sprintf("burnafter-%d", os.Geteuid())), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := generateSocketPath(); !strings.HasPrefix(got, inTmp) {
		t.Errorf("with no private directory, got %s", got)
	}
}

// What somebody else may have left where the directory goes is not used.
func TestFallback_RefusesWhatIsNotPrivate(t *testing.T) {
	ctx := t.Context()
	elsewhere := t.TempDir()
	if err := os.Chmod(elsewhere, 0o700); err != nil { //nolint:gosec // it is a directory
		t.Fatal(err)
	}
	for name, plant := range map[string]func(path string) error{
		"an open directory": func(path string) error {
			if err := os.Mkdir(path, 0o700); err != nil {
				return err
			}
			return os.Chmod(path, 0o777) //nolint:gosec // that is the point
		},
		"a link": func(path string) error { return os.Symlink(elsewhere, path) },
		"a file": func(path string) error { return os.WriteFile(path, nil, 0o600) },
	} {
		tmp := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", "")
		t.Setenv("TMPDIR", tmp)
		if err := plant(filepath.Join(tmp, fmt.Sprintf("burnafter-%d", os.Geteuid()))); err != nil {
			t.Fatal(err)
		}
		c := NewClient(&options.Client{Common: options.DefaultServer.Common, NoServer: true})
		if err := c.Store(ctx, "k", "v", options.WithTTL(60)); err == nil {
			t.Errorf("%s: a secret was stored in it", name)
		}
		if _, err := c.Get(ctx, "k"); err == nil {
			t.Errorf("%s: a secret was read from it", name)
		}
	}
	if left, err := os.ReadDir(elsewhere); err != nil || len(left) != 0 {
		t.Errorf("left where the link goes: %v (%v)", left, err)
	}
}

// All of a file is authenticated: any byte that changes and it does not open.
func TestFallback_TamperedFile(t *testing.T) {
	ctx := t.Context()
	c := NewClient(&options.Client{Common: options.DefaultServer.Common, NoServer: true})
	if err := c.Store(ctx, "tampered", "v", options.WithTTL(3600)); err != nil {
		t.Fatal(err)
	}
	path, err := c.getFallbackFilePath("tampered")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for at, what := range map[int]string{
		0: "version", 1: "nonce", fallbackHeaderSize - 3: "expiry", fallbackHeaderSize: "secret", len(data) - 1: "tag",
	} {
		changed := append([]byte{}, data...)
		changed[at] ^= 0x80                                        // pushes back the expiry, which is not over
		if err := os.WriteFile(path, changed, 0o600); err != nil { //nolint:gosec // in a test directory
			t.Fatal(err)
		}
		if got, err := c.Get(ctx, "tampered"); err == nil || strings.Contains(err.Error(), "expired") {
			t.Errorf("with another %s, Get = (%q, %v)", what, got, err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // in a test directory
		t.Fatal(err)
	}
	if got, err := c.Get(ctx, "tampered"); err != nil || got != "v" {
		t.Errorf("untouched, Get = (%q, %v)", got, err)
	}
}

// Expired files are removed whichever program stored them, and no others.
func TestFallback_CleansUpAfterOtherPrograms(t *testing.T) {
	dir, err := privateDir()
	if err != nil {
		t.Fatal(err)
	}
	old, err := newFallbackHeader(time.Now().Add(-time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	current, err := newFallbackHeader(time.Now().Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	later := append([]byte{}, old...)
	later[0] = fallbackFileVersion + 1

	stays := map[string]bool{}
	for name, f := range map[string]struct {
		data  []byte
		stays bool
	}{
		"burnafter-another-expired": {old, false},
		"burnafter-another-current": {current, true},
		"burnafter-later-version":   {later, true},
		"unrelated":                 {old, true},
	} {
		path := filepath.Join(dir, name)
		stays[path] = f.stays
		if err := os.WriteFile(path, f.data, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(path) }) //nolint:errcheck,gosec
	}
	if err := (&Client{}).cleanupExpiredFallbackFiles(); err != nil {
		t.Fatal(err)
	}
	for path, want := range stays {
		if _, err := os.Stat(path); (err == nil) != want {
			t.Errorf("%s is there: %v, want %v", filepath.Base(path), err == nil, want)
		}
	}
}
