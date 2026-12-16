// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const waitForInput = "BURNAFTER_TEST_WAIT"

// TestMain lets a copy of the test binary be a process that just waits.
func TestMain(m *testing.M) {
	if os.Getenv(waitForInput) != "" {
		os.Stdout.WriteString("ready\n") //nolint:errcheck,gosec
		io.Copy(io.Discard, os.Stdin)    //nolint:errcheck,gosec
		return
	}
	os.Exit(m.Run())
}

// The hash is of the binary that is running, whatever is done to its file and
// whatever is put where it was.
func TestGetClientBinaryHash_IsOfWhatRuns(t *testing.T) {
	want, err := GetCurrentBinaryHash()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, self, 0o700); err != nil { //nolint:gosec // it is run
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), path) //nolint:gosec // a copy of this binary
	cmd.Env = append(os.Environ(), waitForInput+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close() //nolint:errcheck,gosec
		cmd.Wait()    //nolint:errcheck,gosec
	})
	if _, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	check := func(when string) {
		t.Helper()
		got, err := GetClientBinaryHash(int32(cmd.Process.Pid)) //nolint:gosec // pids fit
		if err != nil || got != want {
			t.Errorf("%s: got (%s, %v), want %s", when, got, err, want)
		}
	}
	check("untouched")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check("deleted")
	for _, decoy := range []string{path, path + " (deleted)"} {
		if err := os.WriteFile(decoy, []byte("another program"), 0o600); err != nil {
			t.Fatal(err)
		}
		check("with another file at " + filepath.Base(decoy))
	}
}
