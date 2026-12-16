// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package embedded_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/carabiner-dev/burnafter"
	"github.com/carabiner-dev/burnafter/embedded"
	"github.com/carabiner-dev/burnafter/options"
)

// The embedded server speaks the protocol of the client it ships with. When
// this fails after changing the server, run "make servers".
func TestLaunch(t *testing.T) {
	ctx := t.Context()
	opts := &options.Client{Common: options.DefaultClient.Common, Nonce: "nonce", NoFallbackMode: true}
	opts.SocketPath = filepath.Join(t.TempDir(), "s")
	opts.InactivityTimeout = 2 * time.Second // and then it is gone
	c := burnafter.NewClient(opts, burnafter.WithServerLauncher(embedded.Launch))
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close() //nolint:errcheck
	if err := c.Store(ctx, "k", "v", options.WithTTL(60)); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if got, err := c.Get(ctx, "k"); err != nil || got != "v" {
		t.Errorf("Get = (%q, %v), want v", got, err)
	}
}
