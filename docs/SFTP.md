# burrowd's `sftp` subsystem: the contract

OpenSSH's `scp` speaks SFTP by default since 9.0, so it asks the server for
the `sftp` subsystem (RFC 4254 §6.5). This file is what burrowd serves there,
byte for byte where a client can see it. The sources are RFC 4254 §6.5,
`draft-ietf-secsh-filexfer-02` (version 3) and OpenSSH's `PROTOCOL` §4.8
(`limits@openssh.com`), as listed in [SOURCES](SOURCES.md#sftp-protocol-core).
OpenSSH's `scp`, `sftp` and `ssh` are used only as black boxes.

Numbers below are the draft's: request types `SSH_FXP_*`, status codes
`SSH_FX_*`, attribute flags `SSH_FILEXFER_ATTR_*`.

## The request on the channel

- `subsystem` with the name `sftp`, on burrowd's one session channel, before
  any `exec`, `shell` or other subsystem: accepted (CHANNEL_SUCCESS when a
  reply is wanted), and the window opens as for a command. §6.5's "only one
  of these requests can succeed per channel" holds: `exec` or `shell` after
  it is `exec_twice`, a `subsystem` after any program `subsystem_refused`.
- Any other subsystem name: CHANNEL_FAILURE, `subsystem_refused` in the log,
  as before. The client prints `subsystem request failed on channel 0`.
- Under a forced command (a key's `command=`), `subsystem` is refused
  `subsystem_refused`, whatever its name. `sshd(8)` would run the forced
  command in its place; burrowd keeps a forced-command key to its one command.
- Nothing else changes: key-only authentication, root refused by default, one
  log line per connection (its status is the SFTP server's exit status).

## The process

The server is a `fork` of the user's session process, with no `exec`: it runs
with the authenticated user's uid, gid and groups and nothing more (on a
burrowd that is not root, the invoking user's own). It leads a session of its
own, its working directory is the user's home (`/` when that cannot be
entered), its signals are back at their defaults except SIGPIPE, which it
ignores. Its input is the channel's data, its output the channel's data; it
writes nothing to the channel's extended data. It closes its copies of the
connection's socket and of every pipe end that is not its own.

It exits 0 when its input ends at a packet boundary (the client's EOF or
CLOSE) and 1 on any fatal protocol error below. The session then sends
`exit-status` and CLOSE, as for a command.

## Version and limits

- The first packet must be `SSH_FXP_INIT` with a version of 3 or more; its
  extension pairs are read and ignored. The reply is `SSH_FXP_VERSION` 3 with
  one extension: `limits@openssh.com`, data `1`.
- `SSH_FXP_EXTENDED` `limits@openssh.com` (no further data) answers
  `SSH_FXP_EXTENDED_REPLY` with four uint64s: max packet length 262144, max
  read length 32768, max write length 32768, max open handles 64.
- A packet's length field must be 5 to 262140 (a whole frame, length included,
  at most 262144 bytes). A length outside that, or input that ends inside a
  frame, is fatal: no reply, exit 1.

## Fatal and non-fatal refusals

| what the client sent | reply | then |
|---|---|---|
| a first packet that is not INIT, or INIT below version 3 | none | exit 1 |
| INIT again, or a server-to-client type (`VERSION`, 101–105, 201) | `SSH_FX_BAD_MESSAGE` (5) to its id, or none if it has no id | exit 1 |
| a request cut short, with bytes after its last field, or attributes with flag bits outside the four | `SSH_FX_BAD_MESSAGE` (5) | exit 1 |
| a path over 4096 bytes, with a NUL, or not UTF-8 | `SSH_FX_FAILURE` (4) | continues |
| a handle over 256 bytes; WRITE data over 32768 bytes; offset + length past 2^63 − 1; OPEN flags outside the draft's six, with neither READ nor WRITE, TRUNC or EXCL without CREAT, or APPEND or TRUNC without WRITE; attributes with more than 128 extended pairs | `SSH_FX_FAILURE` (4) | continues |
| REMOVE (13), RMDIR (15), RENAME (18), READLINK (19), SYMLINK (20), any unknown type, any EXTENDED request but `limits@openssh.com` | `SSH_FX_OP_UNSUPPORTED` (8) | continues |
| a handle that is unknown, closed, or of the wrong kind or rights | `SSH_FX_FAILURE` (4) | continues |
| an OPEN or OPENDIR with 64 handles open | `SSH_FX_FAILURE` (4) | continues |

Every STATUS carries an English message and an empty language tag. The
messages are fixed per code: 0 `Success`, 1 `End of file`, 2 `No such file`,
3 `Permission denied`, 4 `Failure`, 5 `Bad message`, 8 `Operation
unsupported`.

## Requests served, and their replies

A filesystem error maps to: missing file or parent `SSH_FX_NO_SUCH_FILE` (2),
permission `SSH_FX_PERMISSION_DENIED` (3), anything else (an existing name
under EXCL, not a directory, I/O) `SSH_FX_FAILURE` (4).

- **OPEN** (3): a file handle, `SSH_FXP_HANDLE` with a 16-byte token. READ
  alone opens read-only without waiting on a fifo; WRITE with CREAT and EXCL
  creates exclusively; WRITE with CREAT and TRUNC creates or truncates; WRITE
  with CREAT alone creates or opens without truncating; WRITE without CREAT
  opens an existing file only (`SSH_FX_NO_SUCH_FILE` otherwise); APPEND makes every write go to the end. A created file's
  permission bits are the request's PERMISSIONS (`& 0777`, default `0666`),
  less the umask. A name that is a directory is refused `SSH_FX_FAILURE` and
  nothing stays open.
- **CLOSE** (4): `SSH_FX_OK`; the handle is gone even when the host's close
  fails, which then answers `SSH_FX_FAILURE`.
- **READ** (5): `SSH_FXP_DATA` with up to `min(length, 32768)` bytes from the
  offset (fewer only at the end of the file); an offset at or past the end
  answers `SSH_FX_EOF` (1); a length of 0 answers DATA with no bytes. The
  handle needs READ.
- **WRITE** (6): every byte at the offset (at the end under APPEND), then
  `SSH_FX_OK`; a write that cannot complete answers `SSH_FX_FAILURE` and
  never `SSH_FX_OK`. The handle needs WRITE.
- **LSTAT** (7), **STAT** (17), **FSTAT** (8): `SSH_FXP_ATTRS` with flags
  `0x0f`: size, uid and gid, permissions (`mode & 07777` with the file-type
  bits `S_IFREG`, `S_IFDIR`, `S_IFLNK`, `S_IFIFO`, `S_IFSOCK`, `S_IFCHR`,
  `S_IFBLK`), atime and mtime in whole seconds (clamped to 0 … 2^32 − 1).
  LSTAT does not follow a final link, STAT does.
- **SETSTAT** (9), **FSETSTAT** (10): applied in this order, each only when
  its flag is set: size (truncate or extend), uid and gid, permissions
  (`& 07777`), atime and mtime; the first that fails answers its status and
  the rest are not tried; else `SSH_FX_OK`. Extended pairs are ignored.
  FSETSTAT's times are set by the path the handle was opened with.
- **OPENDIR** (11): a directory handle. The listing is read whole here, at
  most 65536 names (more is `SSH_FX_FAILURE`), without `.` and `..`.
- **READDIR** (12): `SSH_FXP_NAME` with the next names, at most 64 per reply,
  each with its LSTAT attributes and a longname in `ls -l`'s shape with
  numeric owner and group and the modification time as `YYYY-MM-DD HH:MM`
  (UTC); after the last name `SSH_FX_EOF`. A name whose attributes cannot be
  read is sent with flags 0.
- **MKDIR** (14): mode from PERMISSIONS (`& 0777`, default `0777`) less the
  umask; `SSH_FX_OK`, or `SSH_FX_FAILURE` for an existing name.
- **REALPATH** (16): `SSH_FXP_NAME`, one name: the canonical absolute path
  (every link followed, `.` and `..` taken, relative to the home directory),
  its longname the same text, attributes flags 0. A missing name answers
  `SSH_FX_NO_SUCH_FILE`.

Replies go out in request order; burrowd answers each request before it reads
the next, so a client's pipelined requests wait in the channel's window.

## What a client sees for what is not served

`sftp`'s `rm`, `rmdir`, `rename`, `ln` and `readlink` print the client's own
text for `SSH_FX_OP_UNSUPPORTED` (`Operation unsupported` in OpenSSH 9 and 10)
and, in a batch, end it with status 1. No extension beyond
`limits@openssh.com` is advertised, so the client falls back on the draft's
plain requests (no `posix-rename`, `statvfs`, `fsync`, `expand-path` or
`copy-data`); `scp host:~/path` is not expanded by burrowd.

## Rows

`tools/check-sftp` holds burrowd to this file: protocol rows against the
row program `target/<tier>/rows/sftpserve` (the same server on standard input
and output, in a scratch directory), and OpenSSH `scp` and `sftp` against
burrowd on 127.0.0.1, each file compared byte for byte and each client's exit
status read.
