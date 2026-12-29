# MAP

burrow is an ssh client and server in wolf. This map says what it is made
of, what it speaks and refuses, and what is measured where. Sources are in
[SOURCES](SOURCES.md).

## Milestones

| | milestone | state |
|---|---|---|
| **B0** | the map: scaffold, pinned toolchain and oracle, tiered CI, this census, the differential harness, the prediction | done |
| **B1** | the transport: version exchange, binary packet protocol, `curve25519-sha256`, `ssh-ed25519` host keys against known_hosts, `chacha20-poly1305@openssh.com`, strict kex, ext-info, rekeying, disconnect | done |
| **B2** | auth and keys: `publickey` with `ssh-ed25519` (RFC 4252, 8709), the OpenSSH private key format (`PROTOCOL.key`), `burrow-keygen -t ed25519`, known_hosts appending and hashed `\|1\|` entries | done |
| **B3** | channels and the CLI: a session channel, `exec` and `env`, byte-clean stdin/stdout/stderr, windows, EOF and close, exit status, the `ssh` options den uses | done |
| **B4** | den over burrow: clone, fetch and push through burrow against the pinned `sshd`, GitHub read only, the live push, the static build for PAX | done here; installing it on PAX is PAX's work |
| **B5** | `burrowd`, the server for commands: the transport's server role, a required host key, key-only authentication against `authorized_keys` with StrictModes, one session channel with `exec`, `env` and the exit status, the limits and the log line, privilege separation, git through it, each held to the pinned `sshd` | done here, on Linux and macOS |
| **B6** | burrowd on PAX: started at boot, set-ID into the user, the first-boot host key, git through den | PAX's work (its items: `notes/the-server.md`) |
| **B7** | interactive shells: burrowd grants a pty, each program in a session of its own, held to the pinned `sshd` | the server's half here, on Linux and macOS; PAX's rows are PAX's work |
| **B8** | the interactive client: a pty for `-t`, `-tt`, `RequestTTY` and a shell at a terminal, with `TERM`, the size and the terminal's modes; the local terminal raw and put back however the session ends; window changes; ^C, ^\ and ^Z as bytes; the escape character (`~.`, `~?`, `~~`); the closing line | here: on Linux held to the pinned `ssh` byte for byte (`tools/check-session`), on macOS to fixed facts through burrowd (`tools/check-server-local`) |

`burrow` logs in with an Ed25519 key, runs one command on a session channel
with stdin, stdout and stderr as raw bytes, and exits with the command's
status (255 for every refusal), taking the command line den passes. With
no command it starts the login shell: with no pseudo-terminal under `-T`,
or when stdin is not a terminal, as `ssh -T` does, so `ssh -T
git@github.com` shows GitHub's greeting and exits with GitHub's status; at a
terminal, on a pty (B8), as `ssh` does. Linked as `ssh` on PATH, it carries den's
clone, fetch and push byte for byte as the pinned `ssh` does
(`tools/check-den`).

## Modules

| module | what it is |
|---|---|
| `src/burrow.lu` | `ssh`: the command line, the identities, the login, whether to ask for a pty, the session, the refusal lines, the closing line and exit status |
| `src/keygen.lu` | `burrow-keygen`: `-t ed25519`, `-y`, `-l` |
| `src/kexprobe.lu` | a row program, never installed or built `--static`: the first exchange with strict kex waived through the transport's library option, for `downgrade-caught`; burrow's command line has no waiver on any tier |
| `src/config` | the command line and `~/.ssh/config` (`Host`, `Match host`), first value wins, refusals by name |
| `src/account` | the account burrow runs as: its line in `/etc/passwd`, read bounded (4 MiB) and held strictly; its home behind `~`, its name the default user; with no line, `HOME` and `USER` |
| `src/wire` | RFC 4251 §5's data types, read and written; `ct_eq`, the constant-time comparison |
| `src/refuse` | every refusal by name (one error row), message numbers, disconnect reason codes |
| `src/version` | the version exchange: banner lines, CR LF, the 255-byte bound |
| `src/packet` | the binary packet protocol, one direction: framing, bounds, sequence numbers, sealing |
| `src/chachapoly` | `chacha20-poly1305@openssh.com` over wolf-std's RFC 8439 primitives |
| `src/kex` | KEXINIT, negotiation, `curve25519-sha256`, the exchange hash, key derivation |
| `src/hostkey` | the `ssh-ed25519` host key, its signature on H, its fingerprint, known_hosts (plain and hashed, markers, appended lines) |
| `src/sha1` | SHA-1 and HMAC-SHA1 for hashed known_hosts names only; replaced by wolf-std's when wolf-std#131 lands |
| `src/keyfile` | OpenSSH's private key format (`openssh-key-v1`) for unencrypted Ed25519 keys; the public line; the public half of a file others can read (its `.pub`, else its header, read to the end of the public key and no further) |
| `src/auth` | `publickey` authentication (RFC 4252 §7), `server-sig-algs`, the banner; a key file others can read offered and passed over as the pinned `ssh` does |
| `src/channel` | one `session` channel (RFC 4254) as a state machine with no I/O |
| `src/session` | the session's I/O: stdin, stdout, stderr and the socket, a region per turn; the pty request, the local terminal raw and put back, window changes, the escape character (B8) |
| `src/entropy` | random bytes from `/dev/urandom` |
| `src/deadline` | the time left before one fixed end; an end reached is 0, never a wait without a limit; no I/O |
| `src/clientdial` | the client's name lookup and TCP connection under `ConnectTimeout`: each address in turn against one end |
| `src/transport` | the transport over one TCP connection: start, re-exchange, ext-info, service, known_hosts policy, disconnect; `step`, at most one packet, for both session loops, so a peer's IGNORE, PING or re-exchange never holds a turn |
| `src/kexvec`, `src/sha1vec` | fixed vectors, generated by `tools/vectorgen.py` and `tools/nistvec.py` (never edited by hand) |
| `src/burrowd.lu` | `burrowd`: `server.run` |
| `src/oneproc.lu` | a row program, never installed or built `--static`: burrowd as one root process per connection, for `tools/measure-server`'s comparison only |
| `src/server` | the listener (MaxStartups, the host key checked in a forked child), and per connection the monitor, the worker and the holder, or the one-process program's one process |
| `src/sconfig` | burrowd's command line and its `sshd_config(5)` subset, first value wins, `-T`'s lines, refusals by name; `SetEnv`'s arguments and a session's environment in its one order |
| `src/akeys` | `authorized_keys` as `sshd(8)` documents it: options taken, honoured or admitting nothing; the files' paths (`%h`, `%u`, `%%`) and StrictModes |
| `src/sauth` | authentication from the server's side as a state machine with no I/O: the request, the decision, the tries, a changed user or service |
| `src/mon` | the monitor's checks: the account (passwd and group as root, the running user otherwise), the key against `authorized_keys`, the signature over its own session identifier |
| `src/pipe` | bounded frames between burrowd's processes (length, kind, RFC 4251 strings) |
| `src/sftp` | an I/O-free SFTP version 3 core: bounded framing, initialization, typed handle limits, shape checks and refusals; `src/sftpd` serves it |
| `src/sftpd` | burrowd's `sftp` subsystem: the host layer over `src/sftp` (OPEN, CLOSE, READ, WRITE, LSTAT, STAT, FSTAT, SETSTAT, FSETSTAT, OPENDIR, READDIR, MKDIR, REALPATH), run in a fork of the user's session; the contract is docs/SFTP.md |
| `src/sftpserve.lu` | a row program (`target/<tier>/rows/sftpserve`): `src/sftpd` on standard input and output, never installed |
| `src/sftpcoreprobe.lu` | a test-only stdio bridge for that core, never installed or shipped; no requested filesystem operations |
| `src/worker` | authentication in the unprivileged worker, asking the monitor; or deciding in place in the one-process program |
| `src/schannel` | burrowd's one `session` channel as a state machine with no I/O: requests taken and refused by name, the window, the ends; `pty-req` and `window-change` parsed and kept (B7) |
| `src/ttymodes` | RFC 4254 §8's encoded terminal modes (and RFC 8160's IUTF8), decoded (B7), and the ones a client sends, in the pinned `ssh`'s order (B8); no I/O |
| `src/ptyhost` | the one place burrowd reaches the host's ptys and new sessions, over wolf-std's: the pty opened, sized and set to the client's modes, the slave taken as a controlling terminal, a session led (B7) |
| `src/ssession` | the session's I/O: the command and its three pipes, or (B7) its pty's master, the program's session of its own, the socket, a region per turn, the exit status or signal; the program's environment: burrowd's defaults, the accepted `env` names, `SetEnv`'s variables, then `SSH_CONNECTION` and a forced command's `SSH_ORIGINAL_COMMAND` |
| `src/slog` | the one log line per connection: UTC time, escaped user, fingerprint, outcome, status |
| `src/utmp` | the login records: utmp(5)'s 384-byte record, a pty session's USER_PROCESS and DEAD_PROCESS in utmp and wtmp, a refused password's USER_PROCESS on `ssh:notty` in btmp, as the pinned sshd writes them |
| `src/peer` | the client's address and port from `/proc/net/tcp` and `tcp6` by the socket's inode, RFC 5952 text; `UNKNOWN` where there is none (wolf-std#140) |

## What burrow speaks

| list | burrow offers, in order |
|---|---|
| kex | `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ext-info-c`, `kex-strict-c-v00@openssh.com` |
| host key | `ssh-ed25519` |
| cipher, both directions | `chacha20-poly1305@openssh.com` |
| MAC, both directions | `hmac-sha2-256` (never used: the cipher is an AEAD, which ignores the MAC lists) |
| compression, both directions | `none` |
| languages | none |
| first_kex_packet_follows | false; a wrong guess by the server makes burrow ignore its next packet (RFC 4253 §7.1) |

## What burrowd speaks

The same profile from the server's side. Its KEXINIT is the client's with
the server's indicators: kex `curve25519-sha256`,
`curve25519-sha256@libssh.org`, `ext-info-s`,
`kex-strict-s-v00@openssh.com`; the same host key, cipher, MAC and
compression lists. Negotiation takes the client's lists first (RFC 4253
§7.1). EXT_INFO follows the first NEWKEYS when the client offered
`ext-info-c`, with `server-sig-algs` `ssh-ed25519` alone. Its identification
is `SSH-2.0-burrowd_<version>`. A session channel is confirmed with window 0
and maximum packet 32768, as the pinned `sshd` confirms it, and the window
opens when the command starts.

## Where burrowd differs from the pinned sshd, by name

Each server row holds burrowd's client-visible outcome to the pinned `sshd`'s;
these are the differences the rows name and allow, each recorded beside the
answer it differs from:

| what | burrowd | the pinned `sshd` | row |
|---|---|---|---|
| `SSH_CLIENT` | not set (`SSH_CONNECTION` is) | set | `session-env` |
| `PATH` | `/usr/bin:/bin:/usr/sbin:/sbin` | the same, with its own install's `bin` directory added | `session-env` |
| `XDG_RUNTIME_DIR` | `/run/user/UID` when that is a directory (not a link), the account's, mode 0700; otherwise unset | unset (built with no PAM, whose session module sets it on a Linux login) | `session-xdg-runtime` |
| strict kex | required (`strict_kex_missing`) | offered | the hostile-client rows |

## What burrowd refuses, by name

Each refusal is one log line's `outcome` (or, for one that does not end the
connection, a name in its `refused` list). Where the pinned `sshd` sends a
DISCONNECT for the same condition, burrowd sends the same reason code and
text, so the pinned `ssh` prints the same bytes, and the name is in the log
alone; elsewhere the text is `burrowd: <name>: <detail>`.

**At start**, exit 1 and nothing listens: `host_key_missing`,
`host_key_permissions` (a group- or world-accessible key, or one owned by
another user than root or the running user), `host_key_unreadable`,
`host_key_malformed`, `host_key_unsupported`, `host_key_encrypted`,
`config_unknown` (a keyword `sshd_config(5)` does not list),
`config_unsupported` (one it lists that burrowd lacks, or a value burrowd
does not take), `option_unknown`, `option_unsupported`, `usage`,
`listen_failed`, `privileges_unsupported` (root where the user cannot be
changed: macOS) and `preauth_user_missing` (root without the `burrowd`
account); `config_unsupported` too for `PasswordAuthentication yes` when
burrowd is not root (only root reads `/etc/shadow`).

**Per connection:**

| name | when | the pinned `ssh` prints |
|---|---|---|
| `startups_exceeded` | MaxStartups drops the connection before any byte | `kex_exchange_identification: read: Connection reset by peer` |
| `grace_expired` | not authenticated within LoginGraceTime | the connection closes, as `sshd`'s does |
| `strict_kex_missing` | no `kex-strict-c-v00@openssh.com` in the client's first KEXINIT | (a scripted client: DISCONNECT 3) |
| `no_common_kex`, `no_common_hostkey`, `no_common_cipher` | negotiation | the client finds it first: `Unable to negotiate with … Their offer: …`, byte for byte as against `sshd` |
| the transport's names (`packet_too_long`, `message_unexpected`, `mac_mismatch` and the rest above) | the shared transport, against a scripted client | DISCONNECT with the client's codes |
| `service_refused` | a service other than `ssh-userauth` | |
| `auth_method_refused` | `none`, `keyboard-interactive`, `hostbased`, and `password` while `PasswordAuthentication` is `no` (named, not final) | `Permission denied (publickey).` once `ssh` has spent its methods |
| `auth_account_locked`, `auth_account_expired` | (every method, `sshd(8)`'s rule) the account's `/etc/shadow` password starts with `!`; its expiry date, or its password's inactive period, has passed | `user@127.0.0.1: Permission denied (publickey,password).` |
| `auth_password_bad`, `auth_password_unset`, `auth_password_empty`, `auth_password_unsupported`, `auth_password_over_cap`, `auth_password_expired`, `auth_password_too_long`, `auth_password_change_refused` | (`PasswordAuthentication yes`) the wrong password; no password (`*`, no line); an empty field (`PermitEmptyPasswords no`); a crypt(5) method other than `$7$`; a `$7$` string over the shipped cost; field 3 `0` or the maximum age past (a key still logs in); over 1024 bytes; RFC 4252 §8's change request. Each after the same one hash, but the last two, which run none | `Permission denied, please try again.`, then `user@127.0.0.1: Permission denied (publickey,password).` |
| `auth_key_unlisted`, `auth_user_unknown`, `auth_root_refused`, `auth_strict_modes`, `auth_key_unsupported` | no line admits the key; no such account; root, always; StrictModes; a key that is not `ssh-ed25519`. Alike to the client, so no account is disclosed | `user@127.0.0.1: Permission denied (publickey).` |
| `auth_sig_bad` | a signature that does not verify over the monitor's own session identifier: another session's, another key's | (a scripted client: USERAUTH_FAILURE) |
| `auth_tries_exceeded` | MaxAuthTries | `Received disconnect from … :2: Too many authentication failures` |
| `auth_changed` | the user or service changed between requests | (a scripted client: DISCONNECT 2) |
| `channel_type_refused`, `session_limit` | a channel other than one session | `-W`: `channel 0: open failed: administratively prohibited: open failed` |
| `forward_refused`, `request_refused` | `tcpip-forward` and the like; any other global request | `-R`: `Error: remote port forwarding failed for listen port 0` |
| `pty_refused`, `subsystem_refused`, `x11_refused`, `agent_refused`, `signal_refused`, `env_refused`, `exec_twice`, `request_refused` | each channel request burrowd does not take (named, not final; the program still runs where `sshd` runs it); `pty_refused` by `PermitTTY no` or a key's `no-pty` or `restrict` (B7); `exec_twice` is a second program, `exec` or `shell` after either (a shell is served, with no pty) | `PTY allocation request failed on channel 0`, `subsystem request failed on channel 0`, as against `sshd` |
| `pty_failed`, `pty_malformed`, `pty_twice`, `pty_late`, `window_malformed` | (B7) a `pty-req` the host could give no pty for; one whose TERM (over 255 bytes, or a byte outside `!`..`~`), size (past 65535) or modes (a value cut short) are malformed; a second after one was granted; one after the program started; a `window-change` past 65535. Each answered CHANNEL_FAILURE when a reply is wanted, the connection kept | `PTY allocation request failed on channel 0` |
| `channel_unknown`, `channel_closed`, `window_exceeded`, `channel_packet_too_large`, `window_overflow` | the client's channel misbehaves | (a scripted client: DISCONNECT 2) |
| `nologin`, `exec_failed` | `/etc/nologin` exists (its text on stderr); the shell cannot start | |
| `disconnected`, `closed`, `timeout`, `io` | the client's DISCONNECT, the socket's end, a deadline, a failure | |

A session that ran ends with outcome `ok` and its exit status or signal.

## What burrow refuses, by name

Every refusal prints `burrow: <name>: <detail>`, sends SSH_MSG_DISCONNECT with
the reason code below when the connection can still carry one, and exits 255.

| name | when | reason |
|---|---|---|
| `connect_refused` | nothing listens at the address | (no connection) |
| `banner_too_long`, `banner_too_many` | a line before the server's version over 8192 bytes, or more than 1024 of them | 8 |
| `version_too_long` | the server's identification over 255 bytes, CR LF included | 8 |
| `version_malformed` | not `SSH-protoversion-softwareversion[ SP comments]`, or a NUL | 8 |
| `version_unsupported` | a protoversion other than 2.0 or 1.99 | 8 |
| `packet_too_short`, `packet_too_long` | `packet_length` under 12 or over 262144 | 2 |
| `padding_short`, `padding_overrun` | under 4 bytes of padding, or padding that overruns the packet | 2 |
| `unaligned` | a frame off its multiple of 8 | 2 |
| `mac_mismatch` | a sealed packet whose Poly1305 tag does not verify | 5 |
| `malformed`, `message_unexpected` | a message that does not parse, or arrives where it may not | 2 |
| `no_common_kex`, `no_common_hostkey`, `no_common_cipher`, `no_common_compression` | negotiation finds no common algorithm; RSA, ECDSA, the finite-field and post-quantum hybrid methods, AES and every other name are refused this way | 3 |
| `strict_kex_missing` | the server does not offer `kex-strict-s-v00@openssh.com` (never waived by burrow; `--no-strict-kex` is `option_unknown`) | 3 |
| `strict_kex_violation` | under strict kex, any message the first exchange does not need, including one before the server's KEXINIT | 2 |
| `kex_failed` | an all-zero X25519 output, a Q_S that is not 32 bytes, or a re-exchange the server answers with UNIMPLEMENTED | 3 |
| `host_key_unsupported` | a host key or signature that is not `ssh-ed25519` | 3 |
| `host_key_bad_signature` | the server's signature on H does not verify | 3 |
| `host_key_unknown` | no known_hosts entry, in the user's files or the system's, names this host with an `ssh-ed25519` key | 9 |
| `host_key_changed` | an `ssh-ed25519` entry for this host holds another key (the banner names it, `Offending ED25519 key in FILE:LINE`: the last such line read, the user's files before the system's), a `@revoked` line names this key, or the key changes in a re-exchange | 9 |
| `known_hosts_unreadable` | a known_hosts file exists and cannot be read | 9 |
| `service_refused`, `auth_refused` | the server does not accept the service, or the rows' `none` login | 7, 14 |
| `entropy_unavailable` | `/dev/urandom` cannot be read | 11 |
| `sequence_wrapped` | a sealed direction's sequence number wrapped before a rekey | 2 |
| `disconnected`, `closed`, `timeout`, `io` | the server's own DISCONNECT (its reason is printed), or the socket's end, deadline or failure | (none sent) |
| `host_key_revoked` | a `@revoked` line holds the presented key | 9 |
| `auth_refused` | every identity tried (`user@host: Permission denied (…).`, as `ssh` prints it) | 14 |
| `auth_no_publickey`, `auth_partial` | USERAUTH_FAILURE lists no `publickey`, or says partial success (burrow does one method) | 14 |
| `auth_sig_alg_unsupported` | the server's `server-sig-algs` lacks `ssh-ed25519`: no request is sent | 14 |
| `auth_success_unrequested` | USERAUTH_SUCCESS in answer to a query, or before any request | 2 |
| `key_unreadable`, `key_malformed`, `key_encrypted`, `key_count`, `key_checkint`, `key_unsupported`, `key_mismatch` | an identity file that cannot be used: refused before any connection, and no key byte printed (a file others can read is not refused here: the login passes over it, with the pinned `ssh`'s lines) | (no connection) |
| `channel_open_failed`, `exec_refused`, `shell_refused` | the server refuses the session channel, the command or the shell | 2 |
| `channel_unknown` | a message for a channel burrow did not open | 2 |
| `channel_closed` | data after the server's EOF or CLOSE (never written out) | 2 |
| `window_exceeded`, `channel_packet_too_large`, `window_overflow` | data past burrow's window or maximum packet, or an adjustment past 2^32 − 1 | 2 |
| `account_malformed`, `account_unknown`, `tilde_user_unknown` | the account: `/etc/passwd` over 4 MiB or unreadable, or the uid's line (or `~name`'s) malformed or over 4096 bytes; no line and no absolute `HOME`, or no user name at all; `~name/` for a name with no line (the pinned `ssh`'s `tilde_expand: No such user NAME` first) | (no connection) |
| `option_unknown`, `option_unsupported`, `config_unsupported`, `usage` | the command line or `~/.ssh/config`: a flag or keyword `ssh` lacks (its "Bad configuration option" line), one burrow lacks, a value burrow does not take, a config construct burrow does not read, no destination | (no connection) |

Where the pinned `ssh` prints a line for the same failure, burrow prints that
line first, with the program's own name where `ssh` prints its own
(`ssh: connect to host … port …: Connection refused` when burrow runs as
`ssh`), then `burrow: <name>: <detail>`. A server-opened channel (`x11`,
`auth-agent@openssh.com`, any type) is answered OPEN_FAILURE reason 1 and
named `channel_open_refused` in a debug line; the session goes on. An escape
`ssh` has and burrow does not (`~B`, `~R`, `~V`, `~v`, `~^Z`, `~#`, `~&`,
`~C`) is named `escape_unsupported` on the terminal, sends nothing, and the
session goes on. A pty the server refuses is `ssh`'s line, `PTY allocation
request failed on channel 0`. Where `-t`, `-tt` or `RequestTTY` `yes` or
`force` asked for it, burrow ends with 255 before asking for the command, as
`ssh` does (`tty-refused`); a login shell that asked by default (`auto`)
goes on without one.

`burrow-keygen` refuses by name too, exiting 1 as `ssh-keygen` does:
`exists` (it never overwrites), `type_unsupported`, `passphrase_unsupported`,
and the `key_*` names for `-y` and `-l`.

## The census: what the RFCs and notes ask, and what burrow does

| source | asks | burrow |
|---|---|---|
| RFC 4253 §4.2 | version line ≤ 255 bytes with CR LF; banner lines before it; no NUL | done; a bare LF is accepted, as §4.2 suggests |
| RFC 4253 §4.2 | no `-` in softwareversion | accepted there anyway: deployed servers send one |
| RFC 4253 §6 | padding ≥ 4, frames a multiple of 8, `packet_length` included | plaintext frames, as written; sealed frames align `packet_length` alone, the measured rule (below) |
| RFC 4253 §6.1 | 35000-byte packets at least | up to `packet_length` 262144 received; burrow sends small ones |
| RFC 4253 §7.1 | negotiation, first_kex_packet_follows, no non-kex messages during kex | done |
| RFC 4253 §7.2, §8 | the exchange hash and key derivation | done, held to `tools/vectorgen.py`'s independent vectors |
| RFC 4253 §9, RFC 4344 §3 | rekey at 1 GiB or an hour; before 2^32 packets (2^31 on receipt) | 1 GiB either direction, 2^31 packets either direction, one hour; the server's KEXINIT any time |
| RFC 4253 §11 | DISCONNECT, IGNORE, DEBUG (shown with `-v`), UNIMPLEMENTED | done |
| RFC 8308 | `ext-info-c`; EXT_INFO after NEWKEYS; unknown extensions ignored | done; `server-sig-algs` kept for B2 |
| RFC 8731 | X25519, all-zero abort, 32-byte public values, K as mpint | done |
| RFC 8709 | `ssh-ed25519` key and signature blobs | done; verification is wolf-std's cofactorless Ed25519 |
| RFC 9142 | `curve25519-sha256` SHOULD; `ext-info` SHOULD | done |
| RFC 9142 | `diffie-hellman-group14-sha256` MUST | not implemented: refused by name (`no_common_kex`); every target server offers curve25519 |
| `PROTOCOL` §1.10 | strict kex | done, and required by default |
| `PROTOCOL` §1.9 | PING/PONG | answered; the traffic rows use it |
| `PROTOCOL.chacha20poly1305` | the AEAD, the tag checked before decryption, compared in constant time | done |
| `PROTOCOL.certkeys` | certificate host keys | refused by name (`no_common_hostkey`; burrow does not offer them) |
| RFC 4252 §5.1 | FAILURE's list; partial success | refused by name when the list lacks `publickey` or the success is partial |
| RFC 4252 §5.2 | `none` | sent only when burrow has no identity, to name the methods |
| RFC 4252 §5.4 | the banner, with control characters filtered | shown as the pinned `ssh` shows it (C locale: other than TAB, LF, CR and printable ASCII, every byte as `\ooo`) |
| RFC 4252 §7 | the query, then the signed request over the session identifier | done; the signature is wolf-std's Ed25519 |
| RFC 8308 §3.1 | `server-sig-algs` | honoured: a list without `ssh-ed25519` refuses before any request (the pinned `ssh` tries anyway) |
| `PROTOCOL` §1.11 | EXT_INFO during authentication | read and honoured if sent (burrow does not ask for it) |
| `PROTOCOL` §3.1 | host-bound publickey | not used: it serves agent restrictions, and burrow has no agent (the pinned `ssh` uses it for its signed request) |
| `PROTOCOL.key` | `openssh-key-v1` | read and written for unencrypted Ed25519 keys; an encrypted key, another type, or more than one key refused by name |
| RFC 4254 §5.1, §6.1 | the session channel; clients reject server-opened sessions | done; every server-opened channel is refused (OPEN_FAILURE 1) |
| RFC 4254 §5.2 | windows to 2^32 − 1, maximum packet, extended data | done; burrow offers 2 MiB and 32768, adjusts at half, and refuses data past either by name |
| RFC 4254 §5.3 | EOF and CLOSE, CLOSE answered once | done, in both orders; data after EOF or CLOSE refused |
| RFC 4254 §6.4, §6.5 | `env`, `exec`, `shell` | done (`SendEnv`, `SetEnv`; `exec`, or with no command `shell`, wants a reply, awaited before any input; no `pty-req` before the shell) |
| RFC 4254 §6.10 | `exit-status`, `exit-signal` | the status is the exit code; a signal is 255, as the pinned `ssh` exits |
| RFC 4254 §6.2, §6.3, §6.5 `subsystem` | pty, X11, subsystem | never requested (`-t`, `RequestTTY`, and no command at a terminal without `-T`, are refused by name) |
| `PROTOCOL` §2.1 | `eow@openssh.com` | honoured: burrow sends no more input |
| `PROTOCOL` §2.2, §2.5 | `no-more-sessions@openssh.com`, `hostkeys-00@openssh.com` | not sent; the server's host key list is declined (`UpdateHostKeys` is `no` only) |

## burrowd's processes

Where burrowd runs as root (Linux; PAX in B6), no byte from the network is
parsed as root, and the host key's private half is held only by the
process that signs with it:

| process | runs as | holds | does |
|---|---|---|---|
| listener | root | no private key (a forked child checks the key at start and exits) | accepts, counts unauthenticated connections from a pipe per monitor (MaxStartups), reaps |
| monitor, one per connection | root | the host key, read after its two children are forked; the session identifier; `/etc/shadow`'s text | signs exchange hashes; reads passwd, group, shadow and `authorized_keys`; checks the account's lock, StrictModes, the key and the signature; counts tries; writes the log line |
| worker | the `burrowd` account, cwd `/` | the connection, before authentication | the version, KEXINIT, ECDH, the service and USERAUTH requests, asking the monitor over bounded frames; then hands the transport's state to the monitor and exits |
| holder, then the session | root holding nothing, then the user's uid, gid and groups with no way back | the transport's state, after authentication | the session channel; asks the monitor to sign at a re-exchange |
| the command | the user, leading a session of its own, every signal at its default | its three pipes, or the pty's slave as its controlling terminal | the user's shell with `-c`, or the login shell |
| checker, one password | root, forked by the monitor, one at a time across the server (a one-byte token the listener keeps in a pipe, put back by the listener when a monitor ends holding it) | the monitor's memory, the password and the field | scrypt at the field's cost (at most N = 2^17, r = 8, p = 1: 128 MiB), exits 0 on a match; the memory leaves with it |

The session can ask the monitor to sign an exchange hash for as long as it
lives, as any server whose post-authentication process re-keys without the
host key must allow. Without root (any host), and on macOS always, the same
processes run as the invoking user, and serve only that user.

## Constant time

The one comparison of secret-dependent data burrow makes itself is the
Poly1305 tag check in `chachapoly.open`, through `wire.ct_eq`: every byte
pair is folded into one accumulator before anything is tested, and nothing
is decrypted before it passes. Key derivation, the exchange hash, X25519,
ChaCha20 and Poly1305 are wolf-std's and carry its `ct:` lines. Host keys,
signatures and the exchange hash the server signs are public.

**The user key's signature is not constant time.** burrow signs once per
login with wolf-std's `curve25519.sign`, whose scalar multiplication adds
under a branch on each bit of the secret scalar (std's own `ct:` line
records it as an obligation for its constant-time tier). The seed is never
branched on or indexed by in burrow's own code (`src/keyfile`, `src/auth`).
The hashed known_hosts comparison and the key file's check words use
`wire.ct_eq`, though neither guards a secret.

**burrowd's host key signature is not constant time either,** for the same
reason: the monitor signs each exchange hash with `curve25519.sign`. The
signatures it verifies, and the keys it compares, are public.

## The oracle, measured

OpenSSH 10.0p2 built from its signed tarball (`burrow-oracle.toml`). With
ed25519, ecdsa and rsa host keys, its `sshd` offers (`tools/oracle-probe`):

| list | the pinned sshd |
|---|---|
| kex | `mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com, curve25519-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdh-sha2-nistp384, ecdh-sha2-nistp521, ext-info-s, kex-strict-s-v00@openssh.com` |
| host key | `ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512, rsa-sha2-256` |
| cipher | `chacha20-poly1305@openssh.com, aes128-gcm@openssh.com, aes256-gcm@openssh.com, aes128-ctr, aes192-ctr, aes256-ctr` |
| MAC | the five `-etm` variants, then `umac-64@openssh.com, umac-128@openssh.com, hmac-sha2-256, hmac-sha2-512, hmac-sha1` |
| compression | `none, zlib@openssh.com` |
| EXT_INFO | `server-sig-algs`, `publickey-hostbound@openssh.com`, `ping@openssh.com` |

B2 and B3's black-box findings (`tools/check-session` holds each):

- The pinned `ssh` sends `none` first, queries with plain `publickey`, then
  signs with `publickey-hostbound-v00@openssh.com`; burrow sends no `none`
  (unless it has no identity) and signs with plain `publickey`.
- Its log lines end in CR LF; burrow's in LF. Rows compare lines.
- It shows a banner with every byte outside TAB, LF, CR and printable ASCII
  as `\ooo` (C locale), adding no newline.
- OpenSSH 10's per-source penalties refuse 127.0.0.1 after a few failed
  logins; the rows' `sshd` turns them off.
- `-l` wins over `user@host`.
- A remote killed by a signal: exit 255, nothing printed.
- The session channel is confirmed with window 0 and maximum packet 32768,
  and the window opens once the command runs.
- Under `StrictHostKeyChecking=no` a changed key is warned of and the login
  goes on (password methods disabled), and nothing is written; an unknown
  host's line is `name ssh-ed25519 base64`, hashed as HMAC-SHA1 keyed by the
  20-byte salt under `HashKnownHosts`, and `HostKeyAlias` names it.
- `ssh-keygen` writes 0600 and 0644, base64 in 70-column lines, pads the
  private section to 8 with 1, 2, 3…, prints `-y` with the comment, and on an
  existing file asks to overwrite and exits 1 with no answer.

Three black-box findings shape B1:

- **Sealed frames align `packet_length`, not the whole frame.** Under
  `chacha20-poly1305@openssh.com` the pinned `sshd`'s first sealed packet has
  `packet_length` a multiple of 8, and RFC 4253 §6's whole-frame rule refused
  it (`unaligned`). burrow sends and expects the measured rule; plaintext
  frames keep §6's.
- **No re-exchange before user authentication.** The pinned `sshd` logs a
  client KEXINIT after SERVICE_ACCEPT as a protocol error and answers it with
  UNIMPLEMENTED; it does not start one itself there either. burrow refuses by
  name (`kex_failed`) rather than wait. The rekey rows therefore log in first
  with RFC 4252's `none` method, as an empty-password account the row's
  `sshd` admits.
- **OpenSSH's client offers `zlib@openssh.com` even with `Compression=no`.**
  Its KEXINIT is otherwise byte-identical to burrow's after the cookie, when
  it is given burrow's lists.

## The harness

| tool | what it runs |
|---|---|
| `tools/check-test` | every `src/*_test.lu` on the checked machine, natively and on lupin; complete JSON inventory and summary required, native fallbacks retried checked-only, unsupported never a pass |
| `tools/check-sftp` | the `sftp` subsystem held to docs/SFTP.md: protocol rows against `rows/sftpserve` (framing, malformed and oversized packets, every served request, the refusals) and OpenSSH `scp` and `sftp` against burrowd on loopback, files compared byte for byte (tools/gate `sftp`, `sftp-release`) |
| `tools/check-sftp-core.py` | test-only native stdio integration, malformed/bounded requests and an OpenSSH sftp client recognizing version 3 before REALPATH is deliberately refused; not an SSH or file-transfer acceptance test |
| `tools/check-test-results.py`, `tools/check-test-test.py` | the pinned unit/checked observation judge and full-wrapper fake-toolchain regressions, run by the unit entrypoint; streams retained separately, each backend reported independently |
| `tools/check-transport` | the transport rows: burrow against a row-owned `sshd` on loopback, through `tools/mitm.py`'s relay for the mutation rows |
| `tools/vectorgen.py` | the independent vectors, regenerated and compared byte for byte |
| `tools/oracle-probe` | what the pinned `sshd` offers, through the pinned `ssh -vvv` |
| `tools/fetch-oracle`, `tools/in-container` | the pinned OpenSSH, built by digest in the pinned image |
| `tools/oracle-image`, `ci/oracle-image-contract.json` | one recipe/inputs/snapshot/platform identity for the image tag and saved-image cache; a cold build fetches the locked inputs first, builds with no network and is held to `ci/packages.txt`; verified archive digest, image id, label and platform; warm restore never pulls or builds |
| `ci/oracle-inputs`, `ci/oracle-inputs.lock`, `ci/packages.txt` | every `.deb` the image installs, by size and SHA512 from Ubuntu's signed indexes, fetched from the cache, the archive's pool, Launchpad's librarian or the snapshot; the image's declared package set |
| `ci/oracle-inputs-test.py` | the fetcher against stand-in sources (order, wrong bytes, bounds, rounds); the lock, the declared set, the offline recipe and the wiring |
| `ci/oracle-image-test.py`, `ci/oracle-image-engine-test.py` | hermetic identity/invalidation/corruption rows; real load with pull/build denied, offline probes and unchanged oracle binary digests |
| `tools/oracle-assets`, `ci/oracle-assets-contract.json` | a host-readable archive of the verified compiler/std and complete installed oracle; full inventory, confined paths/links and preserved modes; restored inside the image and checked against the same pins |
| `ci/oracle-assets-test.py`, `ci/oracle-assets-engine-test.py` | unreadable-file, complete-helper, cold/warm, identity, corruption/path, no-row-data and failed-save controls; real installed-file ownership fixture and archive round-trip |
| `tools/check-session` | B2 and B3's rows: authentication, keys, known_hosts (the user's and the system's files), the session, the shell with no pty, and the command line, line endings included, against the pinned `sshd`, `ssh` and `ssh-keygen`; it runs only on Linux, in the pinned container that holds them (the macOS job runs the unit rows, `tools/check-server-local` and the release path's dry run) |
| `tools/check-hostile` | a scripted server that misbehaves (`tools/fakeserver.py`, built on `tools/vectorgen.py`'s primitives) |
| `tools/check-connect-timeout.py`, `tools/timeout-resolver-fixture.c` | `ConnectTimeout` in each step up to the first key exchange, Ctrl+C in each, slow answers after it, and the pinned `ssh`'s bytes for the same cases; the C file is a test-only library that stalls the lookup of reserved `.invalid` names. `tools/check-hostile` runs it |
| `tools/nistvec.py` | NIST's SHA-1 and HMAC-SHA1 vectors (`ci/vectors/nist-sha1.rsp`), regenerated and compared |
| `tools/measure-session` | login to first byte and `cat` throughput against the pinned `ssh`, held to stated margins |
| `tools/check-faults`, `ci/fault-margin-contract.json` | the minor faults a growing `cat` adds per MiB, release `burrow` against the pinned `sshd` and the pinned `ssh` against release `burrowd`, each at most 64: a count, not a timing, so the linux job runs it; `--self-test` first |
| `tools/fetch-den` | den at `burrow-den.toml`'s pin (its commit alone, a clean tree), its own toolchain and `tools/build --native`; den's git oracle held to its digest |
| `tools/denlib.py` | den, its pinned git, and den's fixture shape: service wrappers that pass on only the `GIT_PROTOCOL` that arrived, and log it; a recorder for an `authorized_keys` `command=` that logs the command `sshd` was sent |
| `tools/check-den` | den's ssh rows with burrow as `ssh`, each held byte for byte to the same den command through the pinned `ssh`; the `den-command-*` rows hold the command `sshd` is sent to git's form |
| `tools/check-github` | GitHub's real server, read only, no key: the published host key and the refusal, against the pinned `ssh` |
| `tools/check-live` | the live push and clone-back through both clients, from `BURROW_LIVE_SSH_URL` and `BURROW_LIVE_SSH_KEY` alone, redacted, its work files removed when it ends; `--self-test` against a loopback `sshd` |
| `tools/check-static` | the static binaries: no interpreter, no dynamic section, their digests; den rows through the static `burrow` |
| `tools/check-release` | the draft release path with no upload: the workflows' one pinned commit of the shared release workflow, its smoke job's draft read, the rehearsal's read-only wiring, the pinned adapter's check, this host's archive built and packed twice, and the clean smoke |
| `tools/check-public-text` | no tracked file or path holds an internal work-item id: every file held to the internal families (`FAMILIES`, named in its header), Markdown also to a token's shape, with the names and paths it allows by list; recorded transcripts passed over by path; `--self-test` first |
| `tools/measure-den` | den's clone of a fixed fixture through release burrow against through the pinned `ssh`, interleaved: CPU held to 2x, wall reported |
| `tools/serverlib.py` | burrowd and the pinned `sshd` side by side: one host key, one account, one `authorized_keys`, a known_hosts naming both |
| `tools/check-server` | burrowd held to the pinned `sshd` through the pinned `ssh`: the transport, the host key, authentication, the session, the limits, the log and the processes' users |
| `tools/fakeclient.py`, `tools/check-server-hostile` | a scripted client that misbehaves at each stage, and a thousand silent connections |
| `tools/check-server-git` | git's clone, fetch, push and a refused push through burrowd and through `sshd`, the repositories compared |
| `tools/measure-server` | connect to first byte and `cat` through release burrowd, `sshd` and the one-process program, interleaved, held to stated margins |
| `tools/check-server-local` | burrowd as the invoking user, with burrow and the system ssh client; terminal INT from byte 0x03, and no-pty TERM self-raised by a native test probe on the byte the client forwarded; signal logs, reaping and terminal restoration required |
| `tools/local-term-probe.c`, `tools/check-local-term.py`, `ci/local-term-contract.json` | test-only byte-gated self-raised TERM, no external/group target; non-tty/default/unblocked starting facts and finite failure deadline; wrong/absent byte, caught/blocked TERM, malformed verdict and wiring controls |
| `tools/localproc.py`, `tools/check-local-safety.py`, `tools/check-local-safety-live.py` | direct-parent and lossless-argv checks, nonce-bound child exec reports for changed executable spelling, individual signals and client-before-keeper reap ownership; guarded regressions and real-child timeout/escalation/bystander/descriptor proofs, run by the local tool's entrypoint |
| `tools/local-signal-probe.c` | test-only POSIX foreground probe with untouched default INT disposition and a finite failure deadline; built by cc in the invocation's private scratch, never installed |
| `tools/diag-command-form` | a read-only probe, run by hand: the live fixture's answer to den's old command form, git's, and den's own argv at the pin (taken from den by a recording `ssh`), through both clients, redacted |

## The oracle-image cache

The image tag and CI cache key use the full Containerfile digest, the apt
snapshot and the engine's OS/architecture, under a versioned archive
contract. Custom image names use separate cache namespaces without changing
the recipe identity. A snapshot-only change cannot reuse the previous image.
CI saves the built image before running the suites; it never saves a row's
home, work volume or keys. A warm restore checks the archive digest and the
loaded image's id, identity label and platform, without pulling or building.
A malformed cache fails rather than silently becoming a successful restore.
The existing base/snapshot retries still apply to cold builds, and oracle
binary digests are checked on both paths. Other source/toolchain fetches are
not made offline by the image cache. The real-engine witness forbids pull
and build commands and probes with `--network none`; it does not disconnect
the host.

## The staged-asset cache

The image does not contain the mounted compiler/std or installed oracle.
Those assets have a separate, versioned archive keyed by their full pin files,
image identity, platform and packager. The image reads protected installed
files and streams a host-readable archive; GnuPG/build scratch, row homes and
keys are not included. The complete installed prefix, including runtime
helpers, is kept, not only the three front ends whose digests are pinned.
Every archived file, link and mode is inventoried; unsafe paths and corrupt
payloads fail before installation, and restored programs/std are reverified
inside the image. CI saves after successful staging, before unrelated rows.
It then requires an exact-key server restore and checks the returned archive
against the verified producer receipt. A failed save cannot hide behind a
warning or a green final job.

## Machines

| role | machine |
|---|---|
| builds, unit rows | macOS arm64 workstation; Linux x86-64 in the pinned container |
| burrowd's macOS rows | two macOS arm64 machines (one an 8-core laptop, 24 GiB) |
| oracle rows | Linux x86-64 laptop, 8 cores, in the pinned Ubuntu 24.04 container |
| B4's rows, the live row and the measurements | Linux x86-64 desktop, i7-12700KF, 46 GiB: a six-CPU block, in the pinned container capped at 12 GiB |
| CI | GitHub `ubuntu-24.04` (the gate) and `macos-latest` (unit rows) |

## den over burrow, measured (B4)

den at `ac2332b` (`burrow-den.toml`), built by its own tools at its own
toolchain pin, and its pinned git 2.56.0 as the server. Each den row runs
through burrow-as-`ssh` and through the pinned `ssh` against one `sshd`
(`AcceptEnv GIT_PROTOCOL`), and every compared field is equal: den's exit
code, stdout and stderr, the local and server repositories, and the
`GIT_PROTOCOL` each service received (`version=2` for upload-pack and
receive-pack alike; nothing for the v0 wrapper). The black-box findings:

- **The pinned `ssh` reads `~/.ssh` from the passwd entry, never `$HOME`;**
  so does burrow, which takes `$HOME` only when its uid has no passwd line
  (PAX has no passwd database).
  den passes neither `-F` nor `UserKnownHostsFile`, so the rows install
  their `.ssh` as the container user's own, and both clients read the same
  files.
- den's argv is the one measured for B3, for every URL form: `-p` only for
  `ssh://host:port`, the user kept in the destination,
  `GIT_PROTOCOL=version=2` sent by `SendEnv` for both services. Its remote
  words are git's: the program bare when it is plain (letters, digits and
  `._/+-`), quoted when it is not, the path always quoted, so `sshd` is
  sent `git-upload-pack 'PATH'` (the `den-command-*` rows; den quoted the
  program too until den#65).
- A remote's own stderr (`error: denying non-fast-forward …` from the
  server's receive-pack) reaches den's stderr through either client byte for
  byte.
- den's clone holds the whole history in memory: through the pinned `ssh`,
  its peak RSS was 348 MiB at 30 commits, 954 MiB at 60, 3.3 GiB at 120 and
  12 GiB (the container's cap, SIGKILLed with 40 more large files) at 300
  (den#63). `tools/measure-den`'s fixture is sized to that.

**GitHub, read only** (`tools/check-github`): its server offers
`curve25519-sha256` (burrow's choice; the pinned `ssh` chooses
`mlkem768x25519-sha256`), strict kex, an `ssh-ed25519` host key whose
fingerprint is the published `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`,
`chacha20-poly1305@openssh.com`, and EXT_INFO naming `server-sig-algs` and
`publickey-hostbound@openssh.com`. With no identity, both clients are
refused with `git@github.com: Permission denied (publickey).` and exit 255.
GitHub's ssh service does not hand a command to a shell: it parses it, and
takes the program as a bare word, as git sends it (`git-receive-pack
'PATH'`). A quoted program word (`'git-receive-pack' 'PATH'`), which a
shell accepts, is refused (`Invalid command: …`) through either client.
den sent that form until den#65, which sends a plain program word bare;
burrow passes the command as `ssh` does and changed nothing for it.
`tools/diag-command-form` puts the old form, git's, and den's own argv at
the pin to the live fixture, read only: the old form is refused, and den's
argv is accepted through both clients.

## burrowd, measured (B5)

`tools/measure-server`, release burrowd against the pinned `sshd` and the
one-process build of burrowd (a row program), through the pinned `ssh`, one
host key and one account, interleaved: five rounds of 20 logins each
(connect to the first byte of `echo`), three of 64 MiB through `cat`, the
minimum of each; the server's CPU is the listener's reaped descendants'.
Two takes on the Linux x86-64 desktop's six-CPU block, each with nothing
beside it: a development take at `f61a9ae` and the final gauntlet record at
`be9684f`, with no change between them to the code a login or a transfer
runs:

| measure | development take: burrowd, `sshd`, ratio | final record: burrowd, `sshd`, ratio | margin |
|---|---|---|---|
| connect to the first byte, wall | 80.1 ms, 109.6 ms, 0.73x | 83.5 ms, 111.5 ms, 0.75x | 6x |
| server CPU per login | 6.0 ms, 10.5 ms, 0.57x | 6.5 ms, 11.5 ms, 0.57x | 25x |
| 64 MiB through `cat`, wall | 1.31 s, 0.83 s, 1.58x | 2.01 s, 0.39 s, 5.20x | 12x |
| 64 MiB through `cat`, server CPU | 1.22 s, 0.47 s, 2.60x | 1.89 s, 0.22 s, 8.59x | 6x (50x then) |

The login ratios agree between the takes. The transfer's do not: between
them `sshd`'s own transfer went from 0.83 s to 0.39 s and burrowd's from
1.31 s to 2.01 s, so on this machine the transfer ratio is not stable to
better than about three times, and one take says little about it. The
margins of the time held across that spread: the worse take, 5.20x and 8.59x,
was under half of each, and each margin was at least twice the top of the
range the prediction gave (6x for the wall time, 20x for the CPU). The `cat`
CPU margin is 6x since burrow#86, from that change's record, as a coarse guard
against a return to trunk's cost only; the 8.59x above would fail it.

The one-process build took 79.6 ms and 90.3 ms to the first byte and 5.0 ms
and 5.5 ms of CPU a login, so the separate processes cost 1.01x and 0.93x in
wall time (no difference these takes can see) and 1.20x and 1.18x in CPU
(two more forks a connection, and the monitor's pipe round trips). `sshd`
re-executes itself for every connection, which burrowd, a fork of its
listener, does not; the transfer's cost is burrowd's ChaCha20 and Poly1305
in checked `int` code.

## PAX

`tools/build --static` makes `target/static/burrow` and
`target/static/burrow-keygen`: x86-64 ELF executables with no interpreter
and no dynamic section (`tools/check-static`), which run on a Linux userland
other than the one that built them. A PAX install puts them at `/bin/ssh` and
`/bin/burrow-keygen`. What PAX must supply, and the workarounds:

| need | state |
|---|---|
| a resolver | names resolve through the C library's resolver as on Linux (PAX's README): the DHCP lease or `/etc/pax-net` writes `/etc/resolv.conf`, and `/etc/hosts` is read first, so a line there is the fallback when no DNS server answers; `~/.ssh/config`'s `HostName` with `HostKeyAlias github.com` still works where neither does |
| entropy | burrow reads `/dev/urandom`, refused by name (`entropy_unavailable`) where absent |
| the network | the console kernel's network is a PAX gap of its own |
| `$HOME` | `~/.ssh` is read from `$HOME`: PAX needs no passwd database |
| GitHub's host key | `/etc/ssh/ssh_known_hosts` is read by default, after `~/.ssh`'s files, so a published line pinned there needs no `~/.ssh/config` |
| a root store | not needed: ssh has no X.509 |

## Gaps, named

- wolf-std has no peer address (wolf-std#140): on linux burrowd reads the
  client's address from `/proc/net/tcp` and `tcp6`; elsewhere the log line
  and `SSH_CLIENT` say `UNKNOWN` and port 0.
- wolf-std cannot hand an accepted connection across `exec`, so every
  burrowd process is a fork of the listener, never a fresh image.
- On macOS burrowd serves only the user who runs it (wolf-std cannot change
  a process's user there), and refuses to start as root.
- burrowd runs one program, on a pty when the client asks for one (B7):
  no subsystem, X11, agent or forwarding, each refused by name. A pty's
  session is written to utmp and wtmp, as `sshd` writes it, but has no
  lastlog entry, and burrowd prints no motd or last-login line.
- Each program leads a session of its own (B7; a process group of its own
  before it). With no pty it has no controlling terminal, so a program
  over ssh never reaches the terminal burrowd was started from (PAX's
  console); the session still waits for a stopped program's end (a stop is
  not an end).
- burrowd checks crypt(5)'s `$7$` alone (wolf-std's scrypt): a stock Linux
  account's `$y$` (yescrypt) or `$6$` password is refused by name where
  `sshd` checks it. burrowd changes no password (no
  SSH_MSG_USERAUTH_PASSWD_CHANGEREQ): an expired one is changed at the
  console. wolf strings cannot be wiped, so a password stays in the worker's
  and the monitor's memory until each exits.

- wolf-std has no SHA-1 (wolf-std#131): `src/sha1` is burrow's own, for
  hashed known_hosts names only, until it lands.
- wolf-std has no entropy source; burrow reads `/dev/urandom` (PAX needs one).
- The pinned wolf-std's Ed25519 `verify` accepts small-order keys
  (cofactorless, as RFC 8032 allows); `verify_strict` lands in a later std.
  Its `sign` is not constant time (above).
- wolf-std has no one wait over a socket and a file at the pin: the session
  waits up to 5 ms on each in turn when idle (`src/session`).
- burrow, the client, has no agent, forwarding, certificates, or RSA and
  ECDSA keys; each is refused by name. Its pty request sends 0 for the
  window's pixel sizes (wolf-std reads rows and columns only).
- den's ssh rows run in the local gauntlet only: den's git oracle is built
  in den's own image, whose digest a CI runner is not held to reproduce.
