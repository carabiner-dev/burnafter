// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package common

import (
	"fmt"
	"os"
)

// openBinary opens the binary a process runs.
//
// What the exe link reads as is never used: it is the path the binary had,
// where there may be another file by now, and " (deleted)" is added to it when
// the binary was removed. Opening the link gives the file being run.
func openBinary(pid int32) (*os.File, error) {
	return os.Open(fmt.Sprintf("/proc/%d/exe", pid))
}

// openCurrentBinary opens the binary of this process.
func openCurrentBinary() (*os.File, error) {
	return os.Open("/proc/self/exe")
}
