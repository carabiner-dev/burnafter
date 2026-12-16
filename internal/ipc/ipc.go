// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package ipc is how a client and the burnafter server talk to each other.
//
// A client opens a connection to the server's unix socket for each request: it
// writes the request, reads the response and hangs up. Both ends ask the
// kernel who the other one is before sending it anything or reading anything
// from it, and hang up when it runs as another user.
//
// A message is a header (magic, version and the length of the body) and its
// body. In a body a number is 8 bytes and a string its length in 4 bytes and
// its contents, all big endian.
package ipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"time"
)

var (
	// ErrForeignPeer is returned when the process at the other end of the
	// socket runs as another user.
	ErrForeignPeer = errors.New("the other end of the socket runs as another user")

	// ErrTooLarge is returned when a message is over the reader's limit.
	ErrTooLarge = errors.New("message too large")

	errNotOurs   = errors.New("not a burnafter message of this version")
	errMalformed = errors.New("malformed message")
)

// Op is what a request asks for.
type Op byte

const (
	OpPing Op = iota + 1
	OpStore
	OpGet
)

// Request is what a client sends to the server.
type Request struct {
	Op Op
	// Name of the secret to store or get.
	Name string
	// Nonce of the client, one of the inputs of the secret's key.
	Nonce string

	// Secret to store.
	Secret string
	// TTLSeconds is how long the secret is kept without being read. Zero is
	// the server's default.
	TTLSeconds int64
	// AbsoluteExpirationSeconds is how long the secret is kept, read or not.
	// Zero is no limit.
	AbsoluteExpirationSeconds int64
}

// Response is what the server answers: the secret asked for, if any, or the
// reason why the request failed.
type Response struct {
	Secret string
	Error  string
}

// euid is the user of this process, replaced in tests.
var euid = os.Geteuid

// CheckPeer returns the id of the process at the other end of the connection,
// and fails if it runs as another user.
func CheckPeer(conn *net.UnixConn) (pid int32, err error) {
	pid, uid, _, err := peerCredentials(conn)
	if err != nil {
		return 0, err
	}
	if int64(uid) != int64(euid()) {
		return 0, fmt.Errorf("%w (uid %d)", ErrForeignPeer, uid)
	}
	return pid, nil
}

// Dial connects to the server listening at the socket, once sure that it runs
// as the same user.
func Dial(ctx context.Context, socketPath string) (*net.UnixConn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("connecting to the server: %w", err)
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close() //nolint:errcheck,gosec
		return nil, fmt.Errorf("expected a unix connection, got %T", conn)
	}
	if _, err := CheckPeer(unixConn); err != nil {
		conn.Close() //nolint:errcheck,gosec
		return nil, fmt.Errorf("checking who runs the server: %w", err)
	}
	return unixConn, nil
}

// Call sends a request to the server listening at the socket and returns the
// secret in its response.
func Call(ctx context.Context, socketPath string, req *Request) (string, error) {
	conn, err := Dial(ctx, socketPath)
	if err != nil {
		return "", err
	}
	defer conn.Close() //nolint:errcheck

	// When the context ends so does any read or write in progress.
	stop := context.AfterFunc(ctx, func() {
		conn.SetDeadline(time.Unix(1, 0)) //nolint:errcheck,gosec
	})
	defer stop()

	resp, err := exchange(conn, req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	if resp.Error != "" {
		return "", fmt.Errorf("server error: %s", resp.Error)
	}
	return resp.Secret, nil
}

func exchange(conn io.ReadWriter, req *Request) (*Response, error) {
	if err := writeMessage(conn, req.marshal()); err != nil {
		return nil, fmt.Errorf("sending the request: %w", err)
	}
	resp, err := readResponse(conn)
	if err != nil {
		return nil, fmt.Errorf("reading the response: %w", err)
	}
	return resp, nil
}

// ReadRequest reads a request of at most limit bytes. One that is larger is
// read to its end and dropped, so that its sender gets to read why.
func ReadRequest(r io.Reader, limit int64) (*Request, error) {
	body, err := readMessage(r, limit)
	if err != nil {
		return nil, err
	}
	d := decoder{rest: body}
	req := &Request{
		Op:                        Op(d.byte()),
		Name:                      d.string(),
		Nonce:                     d.string(),
		Secret:                    d.string(),
		TTLSeconds:                d.int64(),
		AbsoluteExpirationSeconds: d.int64(),
	}
	return req, d.finish()
}

func (r *Request) marshal() []byte {
	b := []byte{byte(r.Op)}
	b = appendString(b, r.Name)
	b = appendString(b, r.Nonce)
	b = appendString(b, r.Secret)
	b = appendInt64(b, r.TTLSeconds)
	return appendInt64(b, r.AbsoluteExpirationSeconds)
}

// WriteResponse writes a response.
func WriteResponse(w io.Writer, resp *Response) error {
	return writeMessage(w, appendString(appendString(nil, resp.Secret), resp.Error))
}

// readResponse reads a response. It has no limit: the server is the user's
// own, and memory is taken as the data arrives.
func readResponse(r io.Reader) (*Response, error) {
	body, err := readMessage(r, math.MaxUint32)
	if err != nil {
		return nil, err
	}
	d := decoder{rest: body}
	resp := &Response{Secret: d.string(), Error: d.string()}
	return resp, d.finish()
}

// The header of a message: the magic and version, and the length of the body.
const (
	magic      = "ba\x01"
	headerSize = len(magic) + 4
)

func writeMessage(w io.Writer, body []byte) error {
	if int64(len(body)) > math.MaxUint32 {
		return ErrTooLarge
	}
	b := make([]byte, 0, headerSize+len(body))
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(body))) //nolint:gosec // checked above
	_, err := w.Write(append(b, body...))
	return err
}

func readMessage(r io.Reader, limit int64) ([]byte, error) {
	var header [headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if string(header[:len(magic)]) != magic {
		return nil, errNotOurs
	}
	size := int64(binary.BigEndian.Uint32(header[len(magic):]))
	if size > limit {
		if _, err := io.CopyN(io.Discard, r, size); err != nil {
			return nil, err
		}
		return nil, ErrTooLarge
	}
	// The buffer grows with what is received, not with what was announced.
	var body bytes.Buffer
	if _, err := io.CopyN(&body, r, size); err != nil {
		return nil, err
	}
	return body.Bytes(), nil
}

// appendString appends a string to a body, whose total size is checked when it
// is written.
func appendString(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...) //nolint:gosec // see above
}

func appendInt64(b []byte, n int64) []byte {
	return binary.BigEndian.AppendUint64(b, uint64(n)) //nolint:gosec // only the bits matter
}

// decoder takes the fields of a body one after the other. Once one is missing
// the ones after it are empty, and finish says so.
type decoder struct {
	rest []byte
	bad  bool
}

func (d *decoder) take(n int) []byte {
	if d.bad || n > len(d.rest) {
		d.bad = true
		return nil
	}
	b := d.rest[:n]
	d.rest = d.rest[n:]
	return b
}

func (d *decoder) byte() byte {
	if b := d.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (d *decoder) int64() int64 {
	if b := d.take(8); b != nil {
		return int64(binary.BigEndian.Uint64(b)) //nolint:gosec // only the bits matter
	}
	return 0
}

func (d *decoder) string() string {
	b := d.take(4)
	if b == nil {
		return ""
	}
	// Compared as int64 as an int may not hold it.
	n := int64(binary.BigEndian.Uint32(b))
	if n > int64(len(d.rest)) {
		d.bad = true
		return ""
	}
	return string(d.take(int(n)))
}

// finish fails if a field was missing or if there is something after the last.
func (d *decoder) finish() error {
	if d.bad || len(d.rest) > 0 {
		return errMalformed
	}
	return nil
}
