// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"

	"github.com/carabiner-dev/burnafter/internal/ipc"
	"github.com/carabiner-dev/burnafter/options"
)

// A program does not delete the secrets of another.
func TestRemove_OfAnotherBinary(t *testing.T) {
	ctx := t.Context()
	s, err := NewServer(ctx, options.DefaultServer)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store(ctx, "one", &ipc.Request{Name: "k", Secret: "v", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if err := s.remove(ctx, "another", &ipc.Request{Name: "k"}); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Errorf("deleting the secret of another binary: %v", err)
	}
	if got, err := s.get(ctx, "one", &ipc.Request{Name: "k"}); err != nil || got != "v" {
		t.Errorf("get = (%q, %v), want v", got, err)
	}
	if err := s.remove(ctx, "one", &ipc.Request{Name: "k"}); err != nil {
		t.Errorf("deleting its own: %v", err)
	}
}
