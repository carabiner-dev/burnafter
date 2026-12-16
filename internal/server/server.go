// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/chainguard-dev/clog"

	"github.com/carabiner-dev/burnafter/internal/common"
	"github.com/carabiner-dev/burnafter/internal/ipc"
	isecrets "github.com/carabiner-dev/burnafter/internal/secrets"
	"github.com/carabiner-dev/burnafter/options"
	"github.com/carabiner-dev/burnafter/secrets"
)

const (
	// requestTimeout is how long a client has to send its request, and then to
	// read the response.
	requestTimeout = 5 * time.Second

	// requestOverhead is the room a request has for all but the secret.
	requestOverhead = 64 * 1024
)

// Server keeps the secrets of the clients that connect to its socket.
type Server struct {
	// Server options
	options *options.Server

	// secrets is the key-value map that stores secret metadata
	secrets   map[string]*secrets.Metadata
	secretsMu sync.RWMutex

	// storage is the backend that stores the actual encrypted secret data
	storage secrets.Storage

	// Session ID is the server's secret nonce generated as part of the
	// data required to derive the encryption key.
	sessionID string

	lastActivity time.Time
	activityMu   sync.Mutex

	inactivityTimer *time.Timer

	listener     net.Listener
	requests     sync.WaitGroup // the ones being served
	stopOnce     sync.Once
	shutdownChan chan struct{}

	// ctx holds the server's root context with logger
	ctx context.Context //nolint:containedctx
}

// NewServer creates a new BurnAfter server with the supplied options
func NewServer(ctx context.Context, opts *options.Server) (*Server, error) {
	// Generat the random session ID
	sessionID, err := common.GenerateSessionID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session ID: %w", err)
	}

	// Initialize the storage driver
	var storage secrets.Storage

	// In Linux, try to use the kernel keyring driver to store the encrypted secrets.
	keyringStorage, err := isecrets.NewKeyringStorage(ctx)
	if err == nil {
		clog.FromContext(ctx).Debug("Using kernel keyring storage for secrets")
		// What the keyring does not take is kept in memory.
		storage = isecrets.NewOverflowStorage(keyringStorage)
	}

	// .. but fall back to memory storage if not available
	if storage == nil {
		if runtime.GOOS == "linux" {
			clog.FromContext(ctx).Debugf("Kernel keyring not available, using memory storage: %v", err)
		}
		storage = isecrets.NewMemoryStorage()
	}

	// Create the server
	s := &Server{
		secrets:      map[string]*secrets.Metadata{},
		storage:      storage,
		sessionID:    sessionID,
		lastActivity: time.Now(),
		options:      opts,
		shutdownChan: make(chan struct{}),
		ctx:          ctx,
	}

	return s, nil
}

// Run starts the server and blocks until it shuts down, which it does when it
// has been idle for long, when no secrets remain or when the context ends. The
// requests being served then are finished first.
func (s *Server) Run(ctx context.Context) error {
	if err := removeSocket(s.options.SocketPath); err != nil {
		return fmt.Errorf("failed to remove existing socket: %w", err)
	}

	// Create Unix domain socket listener
	lc := net.ListenConfig{}
	listener, err := lc.Listen(ctx, "unix", s.options.SocketPath)
	if err != nil {
		return fmt.Errorf("failed to listen on socket: %w", err)
	}
	s.listener = listener
	defer s.stop()

	// Set socket permissions to be restrictive (owner only)
	if err := os.Chmod(s.options.SocketPath, 0o600); err != nil {
		return fmt.Errorf("failed to set socket permissions: %w", err)
	}

	clog.FromContext(ctx).Debugf("Server listening on %s", s.options.SocketPath)

	defer context.AfterFunc(ctx, s.stop)()

	// Start cleanup goroutine
	go s.cleanupExpiredSecrets()

	// Start inactivity monitor
	if s.options.InactivityTimeout > 0 {
		s.inactivityTimer = time.AfterFunc(s.options.InactivityTimeout, func() {
			clog.FromContext(ctx).Info("Inactivity timeout reached, shutting down")
			s.stop()
		})
	}

	err = s.serve(ctx)
	s.requests.Wait()
	return err
}

// removeSocket removes the socket that a server left behind, if there is one,
// and fails if what is there is something else.
func removeSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("%s is not a socket", path)
	}
	return os.Remove(path)
}

// stop has the server take no more requests.
func (s *Server) stop() {
	s.stopOnce.Do(func() {
		close(s.shutdownChan)
		s.listener.Close() //nolint:errcheck,gosec
	})
}

// serve takes connections until the server is stopped.
func (s *Server) serve(ctx context.Context) error {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Such as running out of file descriptors: it may pass.
			var passing interface{ Temporary() bool }
			if errors.As(err, &passing) && passing.Temporary() {
				clog.FromContext(ctx).Debugf("Accepting a connection: %v", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return fmt.Errorf("failed to serve: %w", err)
		}
		s.requests.Go(func() {
			defer conn.Close() //nolint:errcheck
			if err := s.serveConn(ctx, conn); err != nil {
				clog.FromContext(ctx).Debugf("Dropped a connection: %v", err)
			}
		})
	}
}

// serveConn serves the request of a connection, if it comes from a process of
// the user running the server.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("expected a unix connection, got %T", conn)
	}
	pid, err := ipc.CheckPeer(unixConn)
	if err != nil {
		return fmt.Errorf("checking the client: %w", err)
	}

	if err := conn.SetDeadline(time.Now().Add(requestTimeout)); err != nil {
		return err
	}
	resp := &ipc.Response{}
	req, err := ipc.ReadRequest(conn, s.options.MaxSecretSize+requestOverhead)
	switch {
	case errors.Is(err, ipc.ErrTooLarge):
		resp.Error = fmt.Sprintf("secret exceeds maximum allowed size (%d bytes)", s.options.MaxSecretSize)
	case err != nil:
		return fmt.Errorf("reading the request: %w", err)
	default:
		s.updateActivity()
		if resp.Secret, err = s.handle(ctx, pid, req); err != nil {
			resp.Error = err.Error()
		}
	}

	if err := conn.SetDeadline(time.Now().Add(requestTimeout)); err != nil {
		return err
	}
	return ipc.WriteResponse(conn, resp)
}

// handle does what a request asks for and returns the secret to answer with.
func (s *Server) handle(ctx context.Context, pid int32, req *ipc.Request) (string, error) {
	switch req.Op {
	case ipc.OpPing:
		return "", nil
	case ipc.OpStore, ipc.OpGet, ipc.OpDelete:
	default:
		return "", fmt.Errorf("unknown request %d", req.Op)
	}

	// The hash of the client's binary is used to derive the encryption key.
	clientHash, err := common.GetClientBinaryHash(pid)
	if err != nil {
		return "", fmt.Errorf("failed to verify client binary: %w", err)
	}
	switch req.Op { //nolint:exhaustive // the others do not get here
	case ipc.OpStore:
		return "", s.store(ctx, clientHash, req)
	case ipc.OpDelete:
		return "", s.remove(ctx, clientHash, req)
	default:
		return s.get(ctx, clientHash, req)
	}
}

// updateActivity updates the last activity timestamp of the server.
func (s *Server) updateActivity() {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()

	s.lastActivity = time.Now()

	// Reset the inactivity timer
	if s.inactivityTimer != nil {
		s.inactivityTimer.Reset(s.options.InactivityTimeout)
	}
}

// cleanupExpiredSecrets runs as a go routine and it periodically removes
// any expired secrets from memory.
func (s *Server) cleanupExpiredSecrets() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.secretsMu.Lock()
			now := time.Now()
			for name, secret := range s.secrets {
				expired := false
				var reason string

				// Check the secret's inactivity expiration time
				if time.Since(secret.LastAccessed) > secret.InactivityTTL {
					expired = true
					reason = "inactivity timeout"
				}

				// Check the absolute expiration date, this will wipe
				// the secret regardless if it has been accesses or not
				// (this absolute date is optional)
				if secret.AbsoluteExpiresAt != nil && now.After(*secret.AbsoluteExpiresAt) {
					expired = true
					reason = "absolute deadline reached"
				}

				// Remove the secret if it's expired.
				if expired {
					clog.FromContext(s.ctx).Debugf("Removing expired secret '%s' (reason: %s)", name, reason)
					delete(s.secrets, name)
					// Also delete from the storage backend
					_ = s.storage.Delete(s.ctx, name) //nolint:errcheck
				}
			}

			// Check if all secrets have been removed
			secretCount := len(s.secrets)
			s.secretsMu.Unlock()

			// If no secrets remain, shutdown the server
			if secretCount == 0 {
				clog.FromContext(s.ctx).Debug("No secrets remaining, shutting down server")
				s.stop()
				return
			}
		case <-s.shutdownChan:
			return
		}
	}
}
