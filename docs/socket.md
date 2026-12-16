# Unix Socket Path Behavior

By default, `burnafter` generates a unique socket path based on the user and the
SHA256 hash of the client binary:

```text
$XDG_RUNTIME_DIR/burnafter/<first-16-chars-of-hash>.sock
```

It is in a directory that only the user can get into: in the user's runtime
directory or, without one, `burnafter-<uid>` in the temporary directory. If that
cannot be used, or the path is too long for a socket, it is
`/tmp/burnafter-<uid>-<first-16-chars-of-hash>.sock`.

This means:

- **Same binary = same socket**: Multiple copies of the same binary share the same server
- **Different user = different socket**: Users running the same binary get a server each
- **Different binary = different socket**: Each unique binary version gets its own isolated server
- **Manual override**: Use `-socket` flag to specify a custom path

Note that two different client binaries can't share the same server, even with the
same socket as the digest verification fails.

Nor can two users: the client and the server each ask the kernel who runs the
other one and hang up if it is someone else. A client that finds another user's
server at its socket uses the fallback storage, or fails to connect if
`NoFallbackMode` is set.

Example:

```bash
# Uses auto-generated socket (e.g., /run/user/1000/burnafter/f440959010e4ebf0.sock)
burnafter store api-key "secret"

# Uses custom socket path
burnafter -socket /tmp/my-app.sock store api-key "secret"
```
