// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package embedded_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/carabiner-dev/burnafter"
	"github.com/carabiner-dev/burnafter/embedded"
	"github.com/carabiner-dev/burnafter/internal/ipc"
	"github.com/carabiner-dev/burnafter/options"
)

// The user's processes cannot read the memory of the server.
func TestLaunch_MemoryIsNotReadable(t *testing.T) {
	readable := func(pid int) error {
		mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
		if err != nil {
			return err
		}
		return mem.Close()
	}

	// That it can read another of its children, and is not root, is what
	// makes the test worth anything.
	child := exec.CommandContext(t.Context(), "sleep", "10")
	if err := child.Start(); err != nil {
		t.Skipf("no process to compare to: %v", err)
	}
	defer func() {
		child.Process.Kill() //nolint:errcheck,gosec
		child.Wait()         //nolint:errcheck,gosec
	}()
	if err := readable(child.Process.Pid); err != nil || os.Geteuid() == 0 {
		t.Skipf("this process can read all memory or none: %v", err)
	}

	opts := &options.Client{Common: options.DefaultClient.Common, NoFallbackMode: true}
	opts.SocketPath = filepath.Join(t.TempDir(), "s")
	opts.InactivityTimeout = 2 * time.Second
	c := burnafter.NewClient(opts, burnafter.WithServerLauncher(embedded.Launch))
	if err := c.Connect(t.Context()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close() //nolint:errcheck
	conn, err := ipc.Dial(t.Context(), opts.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	pid, err := ipc.CheckPeer(conn)
	if err != nil {
		t.Fatal(err)
	}
	if err := readable(int(pid)); !errors.Is(err, os.ErrPermission) {
		t.Errorf("opening the server's memory: %v, want %v", err, os.ErrPermission)
	}
}
