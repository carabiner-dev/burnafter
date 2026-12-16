// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package server

import "golang.org/x/sys/unix"

// DenyDebugging keeps the other processes of the user from attaching a
// debugger to this one and from reading its memory, and the kernel from
// writing it to a core dump. Root still can.
func DenyDebugging() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
