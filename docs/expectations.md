# What to Expect from Burnafter

Burnafter keeps a secret for a while, for one program, in the most secure place
it can use. When that place is not available it uses the next best one, and it
can tell you which it was. If you would rather have nothing than the next best,
you can ask for that too.

It makes secrets hard to come by. It does not make it impossible, and this page
says where the limits are. How it all works is in
[Security and System Architecture](security.md).

## What It Always Does

Wherever the secrets go:

- They are encrypted. No secret is written anywhere in the clear.
- They expire, and then they are removed.
- Other users of the system cannot get them, except for root.
- They belong to one build of one program. Update the program and it starts with
  none.

## Where Secrets Go

From the most secure to the least:

| | In memory | Server | Files |
| --- | --- | --- | --- |
| **`client.Storage()`** | `memory` | `server` | `files` |
| **Used** | When you set `InMemory` | By default, with a server launcher | When the server cannot be used, or you set `NoServer` |
| **Secrets last** | As long as the client | As long as the server runs | Until they expire or the system removes the files |
| **Found by the next run of the program** | No | Yes | Yes |
| **Other users** | Kept out | Kept out | Kept out |
| **Your other programs** | They would have to read the program's memory | They would have to take control of the program | They can work out the key |
| **Someone with the disk** | Nothing there | Nothing there | Nothing there if the directory is in memory. If not, the files, and the key to whoever has the program too |
| **Root** | Gets them | Gets them | Gets them |

In-memory mode is never a step down from the server, nor the other way around.
You choose it, for a program that keeps running and does not share its secrets
with others.

"Nothing there" does not count swap: the system may write the memory of any
program to it. Encrypt it if that matters to you.

## When It Steps Down

### From the server to files

It happens in `Connect`, when:

- The client has no server launcher (see
  [the README](../README.md#the-embedded-server-is-opt-in)).
- The server cannot be started, as in sandboxes that do not let programs run
  others.
- The server starts and does not answer.
- The server at the socket is run by another user.

This is the step that matters: files are out of reach of other users, not of
your other programs.

### Within each one

These make less of a difference, and burnafter takes them without asking:

| Best | Next best | When |
| --- | --- | --- |
| Encrypted secrets in the kernel keyring | In the memory of the server or program, still encrypted | There is no keyring (macOS, some containers), it is full, or the secret is over 32 KB |
| The key of in-memory mode in memory that only the program can read | In its normal memory | Before Linux 5.14, where it is not enabled, and on macOS |
| Files and socket in the user's runtime directory, which is in memory | In a private directory in the temporary one, which may be on disk | `XDG_RUNTIME_DIR` is not set or is not private |

If not even the last one can be had, because someone else took the directory,
burnafter stores nothing in files and returns an error.

## Find Out, or Refuse

Ask the client after `Connect`:

```go
if err := client.Connect(ctx); err != nil {
	return err
}
if reason := client.FallbackReason(); reason != nil {
	log.Printf("secrets go to %s: %v", client.Storage(), reason)
}
```

To have `Connect` fail in place of using files, set `NoFallbackMode`:

```go
opts := *options.DefaultClient
opts.NoFallbackMode = true
```

The command line always allows files, and warns when it stores a secret in one.

## What It Does Not Do

- **Stop what runs as you from getting a secret if it sets out to.** Systems do
  not keep the programs of a user apart. Burnafter checks which program asks for
  a secret, and that stops the ones that take what they find. It does not stop
  one made to go after yours, which can run it under a debugger, or just run it
  and let it use the secret.
- **Protect a secret once you have it.** After `Get` it is in the memory of your
  program, and what you print or put in the environment is out of its hands.
- **Hide a secret in the arguments.** Let `burnafter store` ask for the secret or
  read it from another program. If you give it as an argument it may stay in the
  history of your shell and, while the command runs, other users may see it in
  the list of processes.
- **Keep secrets for good.** They may be gone at any time: when the server stops,
  you log out or the program is updated. Keep the original somewhere else.

## On macOS

The server keeps the secrets encrypted in its memory. It tells programs apart by
the path of their file, so one that replaces the file of another while it runs
may pass as it. Use Linux if you need the best it can do.
