// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package burnafter

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/carabiner-dev/burnafter/options"
)

// A client tells where the secrets go, and why when it is not where they were
// meant to. With no fallback allowed the reason is in the error of Connect.
func TestStorage(t *testing.T) {
	errLaunch := errors.New("not here")
	failing := WithServerLauncher(func(context.Context, *options.Client) error { return errLaunch })
	silent := WithServerLauncher(func(context.Context, *options.Client) error { return nil })
	for name, tc := range map[string]struct {
		opts     options.Client
		launcher Option
		before   Storage
		after    Storage
		reason   error // any, if it is errAny
	}{
		"in memory":          {options.Client{InMemory: true}, failing, StorageMemory, StorageMemory, nil},
		"asked for files":    {options.Client{NoServer: true}, failing, StorageFiles, StorageFiles, nil},
		"no launcher":        {options.Client{}, nil, StorageNone, StorageFiles, errNoLauncher},
		"server not started": {options.Client{}, failing, StorageNone, StorageFiles, errLaunch},
		"server not there":   {options.Client{}, silent, StorageNone, StorageFiles, errAny},
	} {
		t.Run(name, func(t *testing.T) {
			connect := func(noFallback bool) (*Client, error) {
				opts := tc.opts
				opts.SocketPath = filepath.Join(t.TempDir(), "s")
				opts.NoFallbackMode = noFallback
				var clientOpts []Option
				if tc.launcher != nil {
					clientOpts = append(clientOpts, tc.launcher)
				}
				c := NewClient(&opts, clientOpts...)
				if got := c.Storage(); got != tc.before {
					t.Errorf("before Connect: %q, want %q", got, tc.before)
				}
				return c, c.Connect(t.Context())
			}
			isReason := func(err error) bool {
				return errors.Is(err, tc.reason) || (errors.Is(tc.reason, errAny) && err != nil)
			}

			c, err := connect(false)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			if got := c.Storage(); got != tc.after {
				t.Errorf("after Connect: %q, want %q", got, tc.after)
			}
			if got := c.FallbackReason(); !isReason(got) {
				t.Errorf("reason: %v, want %v", got, tc.reason)
			}

			_, err = connect(true)
			if tc.reason == nil {
				if err != nil {
					t.Errorf("Connect with no fallback: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrServerStartFailed) || !isReason(err) {
				t.Errorf("Connect with no fallback: %v, want %v", err, tc.reason)
			}
		})
	}

	c, _ := newServerClient(t, nil)
	if got := c.Storage(); got != StorageServer || c.FallbackReason() != nil {
		t.Errorf("with a server: %q, %v", got, c.FallbackReason())
	}
}

var errAny = errors.New("any reason")
