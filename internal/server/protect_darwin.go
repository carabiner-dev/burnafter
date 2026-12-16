// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package server

import "golang.org/x/sys/unix"

// DenyDebugging keeps the other processes of the user from attaching a
// debugger to this one.
func DenyDebugging() error {
	return unix.PtraceDenyAttach()
}
