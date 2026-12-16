// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package memkey

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	holdKey   = "BURNAFTER_TEST_HOLD_KEY"
	noLocking = "BURNAFTER_TEST_NO_LOCKING"
)

// TestMain lets the test binary be the process whose memory is read.
func TestMain(m *testing.M) {
	switch {
	case os.Getenv(holdKey) != "":
		keyHolder()
	case os.Getenv(noLocking) != "":
		keyWithoutLocking()
	default:
		os.Exit(m.Run())
	}
}

// keyWithoutLocking uses a key in a process that may lock no memory, which the
// hidden kind is.
func keyWithoutLocking() {
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{}); err != nil {
		panic(err)
	}
	nonce, ciphertext := New().Seal([]byte("secret"), nil)
	fmt.Println(len(nonce), len(ciphertext))
}

// A process that cannot have hidden memory does without.
func TestKey_WithoutLocking(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/proc/self/exe")
	cmd.Env = append(os.Environ(), noLocking+"=1")
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "12 22\n" {
		t.Errorf("%v: %.300s", err, out)
	}
}

// marker is in the memory of the key holder for sure.
var marker []byte

// keyHolder uses a key, says so, and once told to go on it writes what is not
// to be found in its memory as it was then: the marker first, which is.
func keyHolder() {
	marker = make([]byte, 32)
	_, _ = rand.Read(marker)
	k := New()
	if !k.Hidden() {
		fmt.Println("not hidden")
		return
	}
	for range 1000 {
		nonce, ciphertext := k.Seal([]byte("secret"), nil)
		if _, err := k.Open(nonce, ciphertext, nil); err != nil {
			panic(err)
		}
	}
	fmt.Println("ready")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n') //nolint:errcheck // any answer will do

	fmt.Println("marker", hex.EncodeToString(marker))
	for i := 0; i < keySize; i += 16 {
		fmt.Println("key", hex.EncodeToString(k.buf[i:i+16]))
	}
	// The state of the hash after reading the key is as good as the key. It is
	// looked for as it is written and as it is in memory.
	h := sha256.New()
	h.Write(k.buf[:keySize])
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary() //nolint:errcheck,forcetypeassert // documented
	if err != nil {
		panic(err)
	}
	state = state[4 : 4+sha256.Size] // after the magic
	var native []byte
	for i := 0; i < len(state); i += 4 {
		native = binary.NativeEndian.AppendUint32(native, binary.BigEndian.Uint32(state[i:]))
	}
	for i := 0; i < len(state); i += 16 {
		fmt.Println("state", hex.EncodeToString(state[i:i+16]))
		fmt.Println("state", hex.EncodeToString(native[i:i+16]))
	}
	runtime.KeepAlive(k)
}

// readMemory returns, by where it is, the memory of a process that it writes
// to: what a debugger gets to read.
func readMemory(t *testing.T, pid int) map[string][]byte {
	t.Helper()
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		t.Skipf("the memory cannot be read: %v", err)
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		t.Skipf("the memory cannot be read: %v", err)
	}
	defer mem.Close() //nolint:errcheck

	memory := map[string][]byte{}
	for line := range strings.Lines(string(maps)) {
		var from, to uint64
		var perms string
		if _, err := fmt.Sscanf(line, "%x-%x %s", &from, &to, &perms); err != nil {
			t.Fatal(err)
		}
		// The race detector maps much more than there is.
		if !strings.HasPrefix(perms, "rw") || to-from > 1<<30 {
			continue
		}
		region := make([]byte, to-from)
		for at := 0; at < len(region); at += os.Getpagesize() {
			// What cannot be read is left as zeros.
			_, _ = mem.ReadAt(region[at:at+os.Getpagesize()], int64(from)+int64(at)) //nolint:errcheck // see above
		}
		memory[strings.TrimSpace(line)] = region
	}
	return memory
}

// Whoever reads the memory of a process does not find its key.
func TestKey_IsNotInReadableMemory(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/proc/self/exe")
	cmd.Env = append(os.Environ(), holdKey+"=1")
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
	defer cmd.Wait()    //nolint:errcheck
	defer stdin.Close() //nolint:errcheck

	out := bufio.NewReader(stdout)
	switch line, err := out.ReadString('\n'); {
	case err != nil:
		t.Fatal(err)
	case line != "ready\n":
		t.Skip("this system has no way to hide memory")
	}
	memory := readMemory(t, cmd.Process.Pid)
	if _, err := io.WriteString(stdin, "\n"); err != nil {
		t.Fatal(err)
	}

	checked := 0
	lines := bufio.NewScanner(out)
	for ; lines.Scan(); checked++ {
		what, text, _ := strings.Cut(lines.Text(), " ")
		part, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for where, region := range memory {
			if at := bytes.Index(region, part); at >= 0 {
				found = append(found, fmt.Sprintf("%#x in %s", at, where))
			}
		}
		if what == "marker" && len(found) == 0 {
			t.Error("what is known to be in memory was not found")
		}
		if what != "marker" && len(found) > 0 {
			t.Errorf("part of the %s is in memory: %v", what, found)
		}
	}
	if checked != 9 {
		t.Errorf("%d things were looked for, want 9", checked)
	}
}
