## Unreleased

- `ConnectTimeout` is one limit, from the start of the name lookup to the end
  of the first key exchange. Before, each wait started a new one, and a name
  server or an address that never answered was not limited at all. The message
  says which step was waiting. The login, the command and later key exchanges
  are no longer limited by it: a server slower than the limit to answer a
  login was cut off before.

- Pin wolf 0.2.49 and lupin 0.1.64. The separate wolf-std pin stays at
  `dc43e7c6`, which has in-place Poly1305 block reads.

- Release archives carry `THIRD-PARTY-NOTICES`: the licences of the code every program built with wolf contains.

- burrowd waits for the SSH connection and the command's terminal or pipes
  together. Idle sessions no longer wake every few milliseconds, and a
  keystroke or its echo need not wait for the other direction's timeout.

- A sealed packet's bytes are copied once. A keyed packet is sealed from its
  payload and padding where they lie: the frame is no longer made and then
  copied, and the cipher's output is no longer copied into the packet; each
  byte is XORed with the keystream straight into the output. The bytes on the
  wire are unchanged. A unit row (`src/sealcopy_test.lu`) holds the seal's
  charge, past its keystream, to one list of the wire length.

- Pin wolf 0.2.44, lupin 0.1.63 and the standard-library revision bundled
  with the compiler. The checked observation fixture names the new pin.
  No source moves.

- The version check (`tools/check-version`, with its self-test) runs in the
  linux job, as it runs in `tools/gate`. No workflow ran it, so a version
  literal added to a hostile-client row on 2026-11-29 passed CI while
  `tools/gate` stopped at its version step. That row now builds burrow's
  identification string from the manifest's version; the bytes it sends are
  unchanged. A second version literal in the sources or the tools now turns
  the linux job red.

- No tracked file or path names an internal work-item id (burrow#36). The
  notes have plain topic names, and comments, docstrings, row fixtures and the
  notes' prose say what an id stood for. `tools/check-public-text` now reads
  every tracked file: every file is held to the internal families its header
  names, and Markdown also to the broad shape it held the documents to.
  Recorded transcripts are kept byte for byte and passed over by path. No
  behaviour changes: burrow's binaries are byte-identical.

- The rekey trace guard (`tools/check-rekey-trace.py`) runs in the linux job
  and in `tools/gate` (burrow#77). It holds the client and transport sources,
  without their trace lines, to pinned digests. Three changes to the client
  had passed it unseen, since nothing ran it on its own; its pin now matches
  the current client. A change to either source outside its trace lines
  moves the pin in the same change, and the failure names both digests.

- Live no-pty TERM is witnessed by a test-only native probe through both
  burrow and the system ssh client (burrow#46). TERM is self-raised by the
  probe only after it reads the 0x03 byte the client forwarded; it signals no
  other process or group. Non-tty/default/unblocked facts, client exit 255,
  the server's TERM log, reaping and terminal restoration must agree. Wrong
  or absent bytes, caught/blocked TERM and a normal deadline exit fail.

- The local terminal tool cleans up recorded children individually after
  verifying their command lines, reaps the client before releasing its keeper,
  and runs guarded and real-child lifecycle regressions (burrow#42). Signal
  witnesses now use byte 0x03 and a default-disposition foreground probe,
  without remote shell self-kill or trap commands. TERM protocol unit checks
  remain alongside the separate no-pty live witness. Cleanup
  identity checks retain argv boundaries on macOS and require the current
  direct parent. A framework interpreter's changed argv[0] is allowed only
  through that child's bound post-exec report, with the entire argument tail
  unchanged; flattened or basename-only matches are refused.

- The unit gate requires complete passing checked observations, not just a
  zero compiler exit. Unsupported retries, native substitutions and incomplete
  or malformed reports fail; native and lupin outcomes remain independent
  (burrow#43). The six monitor-verification assertions run independently under
  the unchanged checked step budget, with the same vectors and verdicts.

- A changed host key's banner names the line that holds the other key,
  `Offending ED25519 key in FILE:LINE`, where the pinned `ssh` prints it:
  the last line read that names the host with another key, the user's files
  read before the system's (burrow#8). The changed-key rows hold the whole
  banner to `ssh`'s line by line.
- The lines burrow prints as the pinned `ssh` prints them (the connect and
  host-key lines, the banners, `Permission denied`) end in CR LF, as `ssh`'s
  own do with stderr a pipe or a file; burrow's own
  `burrow: <name>: <detail>` lines are unchanged (burrow#9, the part
  without a terminal). That covers the command-line and config-file lines
  too, as measured: getopt's two lines and every keyword line end in CR LF;
  `-p`'s `Bad port` and the usage stay LF. Three of those lines now carry
  `ssh`'s own text: `no argument after keyword "port"`, `Bad port 'x'.` and
  `Bad number 'x': Invalid argument`, and a config file's value lines name
  it `FILE line N`. The rows compare all these lines byte for byte.
- burrowd checks every later line of a keyword in its config as it checks
  the first, and refuses a malformed one at start by file and line, as the
  pinned `sshd` does; the first value still wins (burrow#22).
- burrow reads its options after the destination too, as the pinned `ssh`
  does (burrow#38): `burrow host -p 2222 cmd` connects to port 2222 and runs
  `cmd`. Reading stops at the first word that is not an option, which starts
  the command, or at a `--`, which is dropped; a `--` before the destination
  ends option reading for good. A missing argument or an unknown option after
  the destination is refused as one before it. Until now every word after the
  destination was the command, so `burrow host -e` connected and ran `-e`.
- The identity-file warning, `Warning: Identity file F not accessible: No
  such file or directory.`, ends in LF, as the pinned `ssh`'s does; it had
  been given CR LF with the other mirrored lines (burrow#9). The pinned `ssh`
  writes the same bytes to stderr whether it is a pipe, a file or a terminal,
  and so does burrow: rows now hold every mirrored line's ending on a
  terminal too, and the `Connection to HOST closed.` line after `-t`.

### Changed behaviour

- When the port or the user is given more than once on the command line,
  burrow now takes the first one given, wherever it stands, as the pinned
  `ssh` does (burrow#38). The port may come from `-p`, `-o Port=` or an
  `ssh://` destination's port; the user from `-l`, `-o User=` or the
  destination's `user@`. A command line that relied on the old order now
  connects elsewhere or as someone else:

  | Command line | Before | Now |
  |---|---|---|
  | `-p 1 -p 2 host` | port 2 | port 1 |
  | `-p 1 -o Port=2 host` | port 2 | port 1 |
  | `-p 1 ssh://host:2` | port 2 | port 1 |
  | `-l a -l b host` | user b | user a |
  | `-o User=dave -l carol host` | user carol | user dave |
  | `-o User=dave bob@host` | user bob | user dave |

  Unchanged: `-l carol bob@host` is still carol, `ssh://host:2 -p 1` still
  port 2, `-o Port=1 -p 2 host` still port 1. The escape character (`-e`) and
  the config file (`-F`) are still the last given, and `-i` still adds up in
  order. A config file's values still come after the command line's.
- An identity file that group or others may read is now refused as a key,
  not as a session, as the pinned `ssh` does (burrow#68). burrow used to
  refuse before connecting, with four of `ssh`'s lines and its own
  `burrow: key_permissions:` line. Now it connects and offers the key's
  public half, and goes on without the key. It prints `ssh`'s seven lines
  for it only if the server would take that key: the `@` banner,
  `Permissions 0644 for 'F' are too open.`,
  `It is required that your private key files are NOT accessible by others.`,
  `This private key will be ignored.` and `Load key "F": bad permissions`.
  burrow never loads such a file and never signs with it. It reads the
  `.pub` beside it, or else the file's own header, one byte at a time and
  only to the end of the public key (512 bytes at most), so the private
  section is never decoded. A file with no public half to offer gets the
  lines at its turn, whatever the server would take. The same path named
  twice is now tried once.

  | `-i F`, with F at 0644 | Before | Now |
  |---|---|---|
  | the server would take F | refused before connecting, exit 255 | the seven lines, then `Permission denied (publickey).`, exit 255 |
  | the server would not take F | refused before connecting, exit 255 | `Permission denied (publickey).` alone, exit 255 |
  | a usable key named after F | refused before connecting, exit 255 | logs in with the usable key, the seven lines first if the server would have taken F |
  | a usable key named before F | refused before connecting, exit 255 | logs in, nothing printed about F |
  | nothing listening | refused before connecting, exit 255 | the connect line alone, exit 255 |

  Unchanged: a usable file that cannot be loaded (malformed, encrypted, of
  another type) is still refused before connecting, and what counts as
  readable (any permission bit for group or others) is the same.
- The home directory behind `~` and the default remote user now come from
  the account's line in `/etc/passwd`, as the pinned `ssh` takes them, not
  from `HOME`, `USER` or `LOGNAME` (burrow#71). That covers:
  - the default `~/.ssh/config`, `~/.ssh/id_ed25519`, `~/.ssh/known_hosts`
    and `~/.ssh/known_hosts2`, read and, under accept-new, written;
  - `~/` in `-i`, `IdentityFile`, `UserKnownHostsFile` and
    `GlobalKnownHostsFile`.

  `~name/` now expands to that user's home. A name with no line refuses
  with `ssh`'s `tilde_expand: No such user NAME`, as `tilde_user_unknown`.
  `-F` is still taken as written, as `ssh` takes it.

  burrow reads `/etc/passwd` once, at most 4 MiB, and the uid's line must
  have seven fields, a plain name, a decimal gid and a home starting with
  `/`, in at most 4096 bytes. Otherwise it refuses as `account_malformed`.
  The pinned `ssh` is looser here: it takes six fields, an empty or
  relative home and a long line.

  A user with no line in `/etc/passwd` keeps `HOME` and `USER`, else
  `LOGNAME`. The pinned `ssh` refuses that user instead
  (`No user exists for uid N`). The reason is macOS: accounts made in
  System Settings live in the directory service, which the file cannot
  see. With no line, no absolute `HOME`, or no name when one is needed,
  burrow refuses as `account_unknown`. It no longer logs in with an empty
  user name.

  | Situation | Before | Now |
  |---|---|---|
  | `HOME` points away from the account's home | `~/.ssh/…`, `~/…` from `HOME` | from the account's home, as `ssh` |
  | `HOME` unset | `/.ssh/…` | the account's home |
  | no `-l`, `USER=bob` | user `bob` | the account's name, as `ssh` |
  | no `-l`, `USER` and `LOGNAME` unset | an empty user name sent, refused by the server | the account's name; with no passwd line, `account_unknown` before connecting |
  | `-i ~alice/k` | `~alice/k` taken literally | alice's home + `/k`; unknown name: `tilde_expand: No such user alice` |
  | no line in `/etc/passwd` | `HOME`, `USER` | the same (`ssh` refuses) |

## 0.1.0

- Experimental: the first release, a preview. burrow has no post-quantum key
  exchange yet, and burrowd, the server, is young.
- The README says what newer OpenSSH clients' warning about a missing
  post-quantum key exchange means, as one of them prints it against burrowd,
  and how that client turns it off (until burrow#14).
- The documents (README, CHANGELOG, `docs/`) name no internal work-item ids,
  and a gauntlet row, `tools/check-public-text`, fails on one.
- A release path to a draft. A `vX.Y.Z` tag runs the release gate (the
  whole of CI) and then the shared draft-only release workflow the other
  wolf tools use: the release tier built on Linux x86-64 and macOS arm64,
  each archive packed twice and compared, its SHA-256 beside it, both on one
  draft, then downloaded and run on clean runners. Publishing stays a step
  by hand. Before a tag: `release-wiring` on every pull request,
  `release-rehearsal` started by hand on a branch, and `tools/check-release
  --dry` in the gauntlet.

- The version is 0.1.0 and comes from one place. The package manifest names
  it; the identification strings (`SSH-2.0-burrow_0.1.0`,
  `SSH-2.0-burrowd_0.1.0`), `burrowd -V` and `burrow -V` are built from one
  function; the expected-version lines in the rows and the key-exchange
  vectors read the manifest; and a row (`tools/check-version`, in the gate)
  fails if the manifest and the function differ. `burrow -V` prints
  `burrow_0.1.0, burrow (wolf)` on stderr and exits 0, as `ssh -V` prints
  its one line, before any file is read or connection made.
- burrow, the client, takes a terminal (B8). At a terminal with no command,
  and for a command under `-t` (with stdin a terminal) or `-tt`, it asks for
  a pseudo-terminal, as `ssh` does (`RequestTTY` `auto`, `yes`, `force`,
  `no`), carrying `TERM`, the window's size and every mode the local
  terminal has. While the pty is held the local terminal is raw, so the
  remote side echoes and edits, ^C, ^\ and ^Z reach it as bytes, and each
  change of the window's size is sent on; the terminal is put back as it was
  found however the session ends, TERM, HUP and QUIT included, and
  `Connection to HOST closed.` follows. The escape character (`-e`,
  `EscapeChar`, `~` by default) at a line's start: `~.` disconnects, `~?`
  lists, `~~` sends one; `ssh`'s other escapes are refused by name. A
  refused pty is `ssh`'s line; where `-t`, `-tt` or `RequestTTY` asked
  for it, burrow gives up with 255 as `ssh` does, and a login shell that
  asked by default goes on without one. Keystroke timing is hidden as
  `ssh` hides it by default (`ObscureKeystrokeTiming`: keys on a 20 ms grid,
  a PING on a tick with none, for one to three seconds after the last key;
  `no` and `interval:N` honoured). The refusal
  `pty_unsupported` is gone. Rows: `tools/check-session` holds burrow to the
  pinned `ssh` from the same terminal (the `tty-*`, `esc-*` and
  `pty-req-bytes` rows); `tools/check-server-local` holds it to fixed facts
  through burrowd, on macOS in the hosted job.
- burrowd's listener keeps the memory it started with (burrow#30,
  burrow#28). Each 50 ms pass of its loop built its wait lists in the
  daemon's own region, which ends only with the daemon, so an idle listener
  grew about 3 KiB a second, and every ended connection rebuilt its table
  there, about 2 KiB more each. A machine that ran burrowd for days carried
  a listener of over a gigabyte, and every new session's processes, forks
  of it, started that size. Each pass now runs in a region freed at its end,
  and an ended connection is taken out of the table in place. Rows hold the
  listener's anonymous resident memory, beside the pinned `sshd`'s, to
  64 KiB over a minute idle and 32 KiB over three hundred logins (`server-idle-rss`,
  `server-conn-rss`; `local-idle-rss` and `local-conn-rss` on macOS, by
  footprint(1), whose 16 KiB pages give the login row 80 KiB there: the largest
  reading so far plus two pages).
- A session's `XDG_RUNTIME_DIR` is `/run/user/UID` when that is a directory
  (not a link) owned by the account with mode 0700, and unset otherwise
  (burrow#27), as PAX's console login sets it, so a program that keeps a
  per-user socket finds the same place over ssh as at the console. The
  pinned `sshd`, built with no PAM, sets none: a named difference
  (`docs/MAP.md`), held by `session-xdg-runtime`.
- The README and MAP say that pty sessions are written to utmp and wtmp
  (since the login records change), and that names resolve on PAX through
  the C library's resolver (burrow#10).

- burrowd writes the login records `last`, `lastb` and `who` read, as
  `sshd` does (utmp(5)): a session with a pty is a USER_PROCESS in
  `/var/run/utmp` and `/var/log/wtmp` when its program starts (the pty's
  line, the user, the client's address) and a DEAD_PROCESS when it ends,
  whose `ut_exit` says how the program ended (its status, or SIGHUP when
  the connection went), which `sshd` leaves zero; a refused password is a
  USER_PROCESS on `ssh:notty` in `/var/log/btmp`. A command with no pty
  writes none, and with no `/var/run/utmp` (the booted system makes it)
  no utmp slot is written. The session's process tells the monitor its pty in one new
  frame (`pty`); the monitor, root, writes. Held to the pinned `sshd`'s
  records field by field (`tools/check-server`'s utmp and btmp rows).
- A program in a burrowd session starts with the default disposition of
  every signal burrowd does not own, as `sshd` gives it (burrow#25). burrowd
  started by a shell without job control has SIGINT and SIGQUIT ignored, and
  its programs inherited that: Ctrl-C and Ctrl-\ did nothing over `ssh -t`,
  and `kill -INT` did nothing to a command.
- burrowd grants a terminal (RFC 4254 §6.2, §6.7, §8): a `pty-req` where
  `PermitTTY` (now `yes` or `no`, `yes` by default as `sshd`) and the key
  allow it (`no-pty` and `restrict` refuse it, `pty` after `restrict` grants
  it). The pty takes the client's size and every terminal mode it sends that
  the host has; the program runs on it as the leader of a session of its
  own with the pty as its controlling terminal, with TERM and `SSH_TTY`;
  `window-change` resizes it; the session ends with the program, and the pty
  is closed. Malformed and late requests are refused by name, the
  connection kept.
- Every program burrowd runs leads a session of its own, as `sshd` gives
  it: with no pty it has no controlling terminal, so nothing it does reaches
  the terminal burrowd was started from (PAX's console).
- Pin wolf 0.2.39, lupin 0.1.61 and wolf-std's sessions and ptys.
- burrowd takes `SetEnv` (`sshd_config(5)`): `NAME=VALUE` variables set in
  every session, over burrowd's defaults and the accepted `GIT_PROTOCOL`,
  never over `SSH_CONNECTION` or a forced command's `SSH_ORIGINAL_COMMAND`;
  the first line and the first value of a name win; quotes and a trailing
  `#` as the pinned `sshd` reads them; a malformed line refused at start by
  file and line; `burrowd -T` prints a `setenv` line per variable. On PAX
  a command over ssh gets the console's `WOLF_STD`, `LUPIN_STD` and
  `DEN_TLS_ROOTS` this way, with no `. /etc/shrc;` before it.
- Each session's program leads a process group of its own, and burrowd
  leads its own at start. A job-control stop a program draws on burrowd's
  terminal (on PAX, a bare `sudo` over ssh, which asks on the console)
  stopped burrowd's whole group, its listener included, until the machine
  restarted; it now stops that program alone. A stopped program is no
  longer taken for an ended one (its log line read `status 278`, a stop
  by SIGTTOU): its session waits for its end. A session of its own for
  each program, as `sshd` gives, waits for a toolchain call.
- A session reads at most one packet a turn, on both sides. burrowd's
  session stalled when the client sent PINGs (OpenSSH obscures keystroke
  timing that way in a session that asked for a pty) or one IGNORE and then
  nothing while the command's answer waited, so `ssh host` typed into could
  hang; burrow's session likewise stopped reading its standard input after
  a server's IGNORE or PING.
- burrowd serves a shell (RFC 4254 §6.5 `shell`) with no pty: with no
  command, the account's login shell (`-sh`), its stdin, stdout and stderr
  the channel's. A forced command runs in its place; a second program on
  the channel is `exec_twice`; `pty-req` stays `pty_refused`, and a shell
  after it starts with one line on stderr saying it has no terminal.
  `shell_refused` leaves the server's names (burrow, the client, keeps it).
- burrowd checks passwords from `/etc/shadow` where its configuration
  says `PasswordAuthentication yes` (its default stays `no`): crypt(5)'s
  `$7$` (wolf-std's scrypt, the form PAX writes), capped at PAX's shipped
  cost, one check at a time in a process of its own, the same work for
  every refusal; locked and expired accounts refused by every method, as
  `sshd(8)` describes; change requests refused; the log's `key password`.
  The std pin moves to wolf-std `2411d868` for `std.x.crypto.passwd`.
- The repository scaffold: licence, README and its clean-room list.
- Pin wolf 0.2.37, lupin 0.1.59 and the bundled std, and OpenSSH 10.0p2 as
  the black-box oracle, built from its signed tarball in a pinned image.
- B1, the transport: the version exchange, the binary packet protocol,
  `curve25519-sha256`, `ssh-ed25519` host keys against known_hosts,
  `chacha20-poly1305@openssh.com`, strict kex, ext-info, re-exchange at
  RFC 4253 and 4344's limits and on the server's request, and disconnects
  with reason codes; every refusal by name.
- Independent vectors from the RFCs, the transport rows against the pinned
  `sshd`, and tiered CI.
- B2, authentication and keys: `publickey` with `ssh-ed25519` (the query,
  then the signed request), `server-sig-algs` honoured, the banner shown as
  `ssh` shows it; OpenSSH's private key format for unencrypted Ed25519 keys,
  read and written; `burrow-keygen -t ed25519`, `-y` and `-l`; known_hosts
  hashed names (with SHA-1 and HMAC-SHA1 from FIPS 180-4 and RFC 2104),
  `@revoked` and `@cert-authority`, and lines appended under `accept-new`
  and `no`.
- B3, the session and the command line: one command on a session channel,
  `env` and `exec`, stdin, stdout and stderr byte-clean, both windows, EOF
  and CLOSE in either order, the exit status and signals mapped as `ssh`
  maps them; the command line and `~/.ssh/config` den uses; every refusal
  by name with `ssh`'s line beside it.
- The transport writes its state in place, so a session runs each turn in a
  region and a transfer of any size holds a packet's worth of memory; a
  re-exchange no longer lets a later message overtake the ones it kept.
- The session rows against the pinned OpenSSH, hostile-peer rows against a
  scripted server, NIST's SHA-1 vectors, and the measurement against `ssh`.
- B1's `--no-strict-kex` leaves the command line on every tier (it is now
  `option_unknown`); the downgrade row's waiver moves to a row program,
  `rows/kexprobe`, never installed. Rows hold each test option inert for
  security.
- B4, den over burrow: den's clone, fetch and push over `ssh://` and
  scp-like URLs, with burrow linked as `ssh`, held byte for byte to the
  pinned OpenSSH client against the pinned `sshd` (`tools/check-den`, den
  pinned in `burrow-den.toml` and built by its own tools).
- With no command, burrow now logs in before it refuses
  (`shell_unsupported`), so a keyless `ssh -T git@github.com` is refused
  authentication as `ssh` refuses it; GitHub's real server, read only,
  against its published host key (`tools/check-github`).
- The live push row (`tools/check-live`), from its two variables only, with
  a loopback self-test; the static build's check for PAX
  (`tools/check-static`); den's clone through burrow measured against the
  pinned `ssh` (`tools/measure-den`).
- den pinned at `ac2332b`, which sends git's command form (the program word
  bare when it is plain), so den's push through burrow reaches GitHub's
  receive-pack; rows hold the command `sshd` is sent to that form
  (`den-command-*`), and the live row removes its work files when it ends.
- The system known_hosts files are read by default, after the user's
  (`/etc/ssh/ssh_known_hosts` and `/etc/ssh/ssh_known_hosts2`, as `ssh`
  reads them), and `GlobalKnownHostsFile` names others; a match in either
  is accepted, new keys go only to the user's file, and the strict default
  is unchanged (burrow#5).
- With no command, burrow starts the login shell with no pseudo-terminal
  (under `-T`, or when stdin is not a terminal), so `ssh -T git@github.com`
  shows GitHub's greeting and exits 1 as `ssh` does; with stdin a terminal
  and no `-T`, it refuses by name (`pty_unsupported`) before connecting.
  `shell_unsupported` is gone; a refused shell request is `shell_refused`.
- B5, `burrowd`, the server for commands: the transport's server role
  (burrowd's identification and KEXINIT, strict kex required, the host
  key's signature on H, EXT_INFO with `server-sig-algs`, re-exchange either
  way), one required Ed25519 host key checked for its mode and owner, its
  fingerprint printed at start; key-only authentication against
  `authorized_keys` with StrictModes, `command=` honoured and options it
  cannot enforce admitting nothing, root refused always; one session
  channel with `exec`, `env` (`GIT_PROTOCOL` only) and the exit status or
  signal, every other request refused by name; LoginGraceTime,
  MaxAuthTries and MaxStartups; one log line per connection; `sshd(8)`'s
  flags and a subset of `sshd_config(5)`, loopback unless told otherwise.
- burrowd's privilege separation: a monitor per connection holds the host
  key, an unprivileged worker parses every byte before authentication, and
  the session takes the user's ids with no way back; on macOS, and without
  root, burrowd serves the user who runs it.
- The server's rows against the pinned `sshd` (`tools/check-server`), a
  scripted hostile client (`tools/check-server-hostile`), git through
  burrowd (`tools/check-server-git`), burrowd's macOS rows
  (`tools/check-server-local`), its static binary, and the measurement
  against `sshd` and a one-process build (`tools/measure-server`).
