# File copy: the `sftp` subsystem

The contract is [docs/SFTP.md](../docs/SFTP.md). This note holds the
prediction, written before any change to burrowd, and the evidence index.

## Prediction

Written at trunk `19d44a6`, from RFC 4254 §6.5, draft-ietf-secsh-filexfer-02
and OpenSSH's `PROTOCOL` §4.8, before any run of a client against the change.

**Design.** `src/schannel` accepts `subsystem sftp` once, like `exec`, and
refuses it under a forced command. `src/ssession` starts it as it starts a
command: three pipes and a `fork`, but the child runs `src/sftpd`'s loop
instead of an `exec`, so it holds the user's ids and nothing new. `src/sftpd`
is the host layer over `src/sftp`'s framing, version, limits, shape checks
and handle table; `src/sftp` stays I/O-free and its own rows do not move.
`src/sftpserve.lu` is the same loop on standard input and output, a row
program only (`target/<tier>/rows/sftpserve`).

**Rows** (`tools/check-sftp`, one `PASS` or `FAIL <row>` line each at
column 0):

| row | what it holds | at trunk (stub probe, subsystem refused) | after |
|---|---|---|---|
| `sftp-serve-version` | INIT 3 answers VERSION 3 + `limits@openssh.com`; the limits reply | PASS (the core) | PASS |
| `sftp-serve-frame-bound` | lengths 0, 1, 4, 262141, 2^32 − 1 and a cut frame: exit 1, no reply | PASS (the core) | PASS |
| `sftp-serve-malformed` | a cut-short OPEN, trailing bytes, an attribute flag 16: BAD_MESSAGE, exit 1 | PASS (the core) | PASS |
| `sftp-serve-oversized` | WRITE of 32769 bytes: FAILURE, and the next request answered | PASS (the core) | PASS |
| `sftp-serve-unsupported` | REMOVE, RMDIR, RENAME, READLINK, SYMLINK, an unknown EXTENDED: OP_UNSUPPORTED, the file untouched | PASS (the core) | PASS |
| `sftp-serve-write-read` | OPEN/WRITE/CLOSE, OPEN/FSTAT/READ to the end, READ past the end is EOF, the bytes on disk | FAIL (OPEN unsupported) | PASS |
| `sftp-serve-handles` | 64 handles, the 65th FAILURE, a forged, a closed and a wrong-rights handle FAILURE | FAIL | PASS |
| `sftp-serve-paths` | missing NO_SUCH_FILE, REALPATH `.`, MKDIR twice, OPENDIR/READDIR then EOF, OPEN of a directory FAILURE | FAIL | PASS |
| `sftp-serve-setstat` | SETSTAT permissions, FSETSTAT size, times | FAIL | PASS |
| `sftp-scp-put` | `scp` of a 1000-byte file to burrowd: exit 0, bytes equal | FAIL (`subsystem request failed on channel 0`) | PASS |
| `sftp-scp-get` | `scp` of a 1000-byte file written by the row: exit 0, bytes equal | FAIL (same) | PASS |
| `sftp-scp-large` | 3 MiB + 17 bytes, more than one 2 MiB window, put then get: exit 0, bytes equal | FAIL (same) | PASS |
| `sftp-batch` | `sftp -b`: put, get, ls, mkdir, put into it, ls it: exit 0, files equal, names listed | FAIL (same) | PASS |
| `sftp-batch-refused` | `sftp -b` with `rm`: exit 1, `Operation unsupported` on stderr, the file still there | FAIL (exit 255, subsystem refused) | PASS |
| `sftp-subsystem-other` | `ssh -s host nosuch`: nonzero exit, `subsystem request failed on channel 0` | PASS (control) | PASS |

So the red-first commit shows exactly nine FAILs: `sftp-serve-write-read`,
`sftp-serve-handles`, `sftp-serve-paths`, `sftp-serve-setstat`,
`sftp-scp-put`, `sftp-scp-get`, `sftp-scp-large`, `sftp-batch`,
`sftp-batch-refused`; the same on macOS (the system OpenSSH 9.9 clients) and
Linux (OpenSSH clients in the container).

**Plants** (each one file, one hunk, on its own branch off the head; the
predicted FAIL set exact, the same locally and hosted):

1. *The subsystem refused again* (`src/schannel`, `sftp` no longer accepted):
   FAIL `sftp-scp-put`, `sftp-scp-get`, `sftp-scp-large`, `sftp-batch`,
   `sftp-batch-refused`; every `sftp-serve-*` row passes.
2. *A short write* (`src/sftpd`, WRITE drops its last byte and answers OK):
   FAIL `sftp-serve-write-read`, `sftp-scp-put`, `sftp-scp-large`,
   `sftp-batch`.
3. *A read past the end not answered with EOF* (`src/sftpd`, FAILURE in its
   place): FAIL `sftp-serve-write-read`, `sftp-scp-get`, `sftp-scp-large`,
   `sftp-batch`; the clients read until EOF, so their gets fail.

**Hosts.** macOS on the Air: the system's `/usr/bin/scp`, `sftp` and `ssh`
(OpenSSH 9.9p2), burrowd unprivileged as the invoking user. Linux: an
Ubuntu 24.04 container with its `openssh-client` package, burrowd
unprivileged as an ordinary account made in the container.

## Evidence index

- **Red first** (macOS, the Air, OpenSSH 9.9p2 clients, at `14faa07`): eleven
  FAILs, not the nine predicted. The nine came red for the predicted reasons;
  the client rows printed exactly the issue's two lines (`subsystem request
  failed on channel 0`, `scp: Connection closed`), exit 255. The two misses:
  `sftp-serve-malformed` and `sftp-serve-oversized` hold this contract's
  STATUS messages (`Bad message`, `Failure`), which the core did not yet have
  (`Malformed SFTP request`, `Invalid SFTP value or limit exceeded`).
- **First green** (`001f2cd`): every `sftp` row on both tiers, the unit rows
  and `check-server-local`; `fmt` red, fixed by formatting commits.
  `sftp-serve-setstat` had failed once (`6906553`): the row set times before
  truncating, and a truncation moves the modification time; the row was
  reordered, not the server.
- **Plants** (`001f2cd`): each red on exactly its predicted rows; the
  subsystem plant with the issue's two lines, the short write by digest, the
  read past the end as `read remote … : Failure`. Records, the final head's
  green and the Linux take are cited in the pull request.
