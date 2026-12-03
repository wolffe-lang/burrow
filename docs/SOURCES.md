# Sources

Every document burrow was written from, by number and version, and what was
read in it. Nothing else was consulted. The clean-room rule is in the
[README](../README.md#clean-room): no ssh implementation's code or tests are
ever read; OpenSSH is used only as a pinned black box (`burrow-oracle.toml`).

The RFC texts were fetched from `https://www.rfc-editor.org/rfc/rfcNNNN.txt`
on 2026-11-05; the digest is of the text file as fetched.

## SSH RFCs

| document | sha256 of the text | read for B1, and for B2 and B3 |
|---|---|---|
| RFC 4250, SSH Assigned Numbers | `eb3a9d7c3e1fae53c038d5ae62a73e62280d1dde8b246129969c95e4d0909341` | §4.1 message numbers, §4.2.2 disconnect reason codes; B2/B3: §4.1.2 the userauth and connection numbers, §4.3 channel open failure reasons |
| RFC 4251, SSH Architecture | `23a5052796d29edc2f0ff4f5be557df244544d129cfc26ed51971a6485eff4ef` | §5 data types (byte, boolean, uint32, uint64, string, mpint, name-list, with §5's examples), §6 algorithm naming |
| RFC 4252, SSH Authentication | `a36b882cf77b107335d49921b5e955b4ba78e253205dfbce5096ebc0e78bdf14` | §5, §5.1 and §5.2: the request format and the `none` method the rekey rows log in with; B2: §5.1 FAILURE's list and partial success, §5.3, §5.4 the banner, §6 numbers, §7 `publickey` (the query, PK_OK, the signed data and request) |
| RFC 4253, SSH Transport Layer | `b471173305154f6c66facffcf7a4a25fc5c32765cb30542120be6c20a88f1ed3` | §4.2 version exchange, §5.1 the 1.99 version, §6 and §6.1 the binary packet protocol, §6.4 sequence numbers, §7 and §7.1 negotiation and first_kex_packet_follows, §7.2 key derivation, §7.3 NEWKEYS, §8 the exchange hash, §9 re-exchange, §10 service request, §11 DISCONNECT, IGNORE, DEBUG, UNIMPLEMENTED, §12 message numbers |
| RFC 4254, SSH Connection | `bfc727e9350067eaa49edeecc3d32f1e3518dd57cf3c36ceed02177156c5703f` | §4 global requests; B3: §5.1 to §5.4 (open, windows, data and extended data, EOF and CLOSE, requests), §6.1 sessions, §6.3.2 x11 opens, §6.4 `env`, §6.5 `exec`, §6.9 signals, §6.10 `exit-status` and `exit-signal`; later: §6.5 `shell` |
| RFC 4256, keyboard-interactive | `000091bd78ea7a4c71e2c0bd2c20998f0d0d775c71160b0f6c18fbe12d5a1233` | fetched; not needed by B1 |
| RFC 4344, SSH Transport Encryption Modes | `be7136101f41619175421f0343866bd9a4eee0b32b74a29f29e8fd26e7ef01ce` | §3 rekeying: §3.1 the 2^32-packet bound (2^31 on receipt), §3.2 the block bound |
| RFC 4419, DH group exchange | `20b76eff3be0c2311636e03604b1ddb9d5368fadd75a39c0c831fa7e04da0ad6` | fetched for reading; burrow refuses its method names |
| RFC 8308, Extension Negotiation | `c7d36121bcd0f242af19d660a3bbafb3c829d78df6f32fbd3e5c71a408e0ce8c` | §2.1 to §2.5: the `ext-info-c` indicator, EXT_INFO's format and order, unknown extensions ignored; B2: §3.1 `server-sig-algs` |
| RFC 8332, rsa-sha2 | `b194d8da7a5b07cf6763954b687fb2380565c8277d52c105a8eacdf00ffc44d9` | fetched, to name the RSA algorithms burrow refuses |
| RFC 8709, Ed25519 and Ed448 keys | `ea4aa3a8feec6bd5b1cc7847a6d08cd0afae49d12220cac1e2c39bc72c29fd3d` | §4 public key format, §5 and §6 signature format, §7 verification; B2: the same for user keys |
| RFC 8731, curve25519-sha256 | `26dcf1e8481d83e0b2403e41df47df3fb08cae154d1e464631a23b3cd025f9d1` | whole: §3 the method, the all-zero abort, string-encoded public values, §3.1 the shared secret as an mpint |
| RFC 9142, key exchange guidance | `68226c742986b83511fbc958cfa8bf5b51a8fdefdcae146d7ea41f2e4be79026` | §3.1.1 curve25519-sha256 (SHOULD), §3.5 ext-info (SHOULD), §4's table |

RFC 8731 says its exchange hash has the structure of RFC 5656 §4. RFC 5656 is
not on the reading list and was not read: burrow's hash is RFC 4253 §8's with
`e` and `f` replaced by the string-encoded Q_C and Q_S of RFC 8731 §3, and the
handshake rows against the pinned `sshd` confirm it.

## SFTP protocol core

The private core uses `draft-ietf-secsh-filexfer-02`, the version 3
Internet-Draft, §§3–8: framing, initialization, attributes, requests,
responses and extensions. The text was fetched from
`https://www.ietf.org/archive/id/draft-ietf-secsh-filexfer-02.txt` on
2026-12-02, SHA-256
`3f69664d8050a28a23ca63b21973cdd42ddab88f1db161c29d79d4fc132c5deb`.
It is an expired draft, not a published RFC.

The limits extension is OpenSSH's published `PROTOCOL` §4.8, revision
1.55, also read from the `V_10_0_P2` tag's raw protocol-note file on
2026-12-02, SHA-256
`62ef4f89e323fc357321cdbd39200c53f5dc95af22080900b603c240a1c41ed2`.
No OpenSSH implementation source was read. The native stdio row uses an
OpenSSH sftp client only as a black box; it must recognize the version and
limits before the core refuses filesystem operations. This core is not yet
an enabled burrowd subsystem.

## The primitives' specifications

Read for the independent vector generator (`tools/vectorgen.py`), which
implements each from its text; burrow itself uses wolf-std's
implementations.

| document | sha256 of the text | read |
|---|---|---|
| RFC 7748, Elliptic Curves for Security | `279ca0ecc5e92e2962e27b846986aeb74729d9dd34bd4a04a362f80dcb596ad3` | §5 X25519 and the §5.2 test vector, §6.1 |
| RFC 8032, EdDSA | `ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3` | §5.1 Ed25519 key generation, signing and verification, §7.1 TEST 1 |
| RFC 8439, ChaCha20 and Poly1305 | `25bef70fbf7a07ff45c2fe4cb7c6ce954eac687413d8610603268b4e4415324c` | §2.3 the block function, §2.4 the cipher and §2.4.2's vector, §2.5 Poly1305 and §2.5.2's vector |

## OpenSSH's protocol notes

The notes are read from a release tarball's top level, the tarball's
signature verified first. Only these files were extracted; no `.c` or `.h`
file of any release was opened.

| file | from | version line | read |
|---|---|---|---|
| `PROTOCOL` | openssh-10.0p2.tar.gz | `$OpenBSD: PROTOCOL,v 1.55 2024/01/08` | §1 transport changes: §1.5 `-etm` MACs, §1.7, §1.8 `curve25519-sha256@libssh.org` (identical to RFC 8731), §1.9 ping, §1.10 strict kex, §1.11 EXT_INFO during authentication; §5.1 public key format |
| `PROTOCOL.chacha20poly1305` | openssh-10.0p2.tar.gz | `$OpenBSD: PROTOCOL.chacha20poly1305,v 1.5 2020/02/21` | whole |
| `PROTOCOL` | openssh-10.6p2.tar.gz | `$OpenBSD: PROTOCOL,v 1.60 2026/02/09` | §1 (its strict-kex and chacha20-poly1305 sections now point at Internet-Drafts, which were not read) |
| `PROTOCOL.key` | openssh-10.0p2.tar.gz | `$OpenBSD: PROTOCOL.key,v 1.4 2024/03/30` | B2: whole (the frame of `openssh-key-v1`; the private key's own fields "as for the agent", whose draft is not on the reading list, were measured from the pinned `ssh-keygen`'s files instead) |
| `PROTOCOL` | openssh-10.0p2.tar.gz | `$OpenBSD: PROTOCOL,v 1.55 2024/01/08` | B2/B3: §1.11 EXT_INFO during authentication, §2.1 `eow@openssh.com`, §2.2 `no-more-sessions@openssh.com`, §2.5 `hostkeys-00@openssh.com`, §3.1 host-bound publickey, §5.1 and §5.2 key formats |
| `PROTOCOL.agent` | openssh-10.0p2.tar.gz | | B2: read; it points at an Internet-Draft for the agent protocol, which was not read |
| `PROTOCOL.certkeys` | openssh-10.0p2.tar.gz | | extracted; not needed (burrow takes no certificates) |

The tarballs: `openssh-10.0p2.tar.gz` sha256
`021a2e709a0edf4250b1256bd5a9e500411a90dddabea830ed59cef90eb9d85c` and
`openssh-10.6p2.tar.gz` sha256
`9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b`, each
with a good signature by `7168B983815A5EEF59A4ADFD2A3F414E736060BA` from
`RELEASE_KEY.asc` (sha256
`c4a6f4692c9b8e75ec096add049fe0314b3ceff9410321f1e85907cf7a864269`).

## SHA-1 and HMAC-SHA1 (B2, hashed known_hosts names only)

| document | sha256 | read |
|---|---|---|
| FIPS 180-4, Secure Hash Standard (NIST.FIPS.180-4.pdf) | `0455b406d89648d20cbde375561e19c245b9815e894164c2670772e3d54deb82` | §3.2 ROTL, §4.1.1 the functions, §4.2.1 the constants, §5.1.1 padding, §5.3.1 the initial value, §6.1 SHA-1 |
| RFC 2104, HMAC | `64d5245a9101929025336e470e3737f118704001249d503c85a86e19fe9fbb01` | §2 the construction |
| NIST, SHA-1 examples with intermediate values (SHA1.pdf) | `1b832b7c60f2a8961a0b5e2efa383fdcb10d2e1351ac980a6ff958aa091cc78c` | the two examples' digests |
| NIST CAVP shabytetestvectors.zip | `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8` | SHA1ShortMsg.rsp, SHA1LongMsg.rsp, as vectors (`ci/vectors/nist-sha1.rsp`) |
| NIST CAVP hmactestvectors.zip | `418c3837d38f249d6668146bd0090db24dd3c02d2e6797e3de33860a387ae4bd` | HMAC.rsp's [L=20] section, as vectors |
| NIST, HMAC-SHA1 examples (HMAC_SHA1.pdf) | `34c4c6c33d4a4464e5b01ead3c1521249b7828bcdf982eac2be42e73a96f763d` | fetched beside the CAVP files |

The documents were fetched from nvlpubs.nist.gov, csrc.nist.gov and
rfc-editor.org on 2026-11-05. No SHA-1 or HMAC library's source was read;
`tools/nistvec.py` cross-checks its copy of the vectors against Python's
hashlib as a black box, and `tools/vectorgen.py` uses hashlib's HMAC-SHA1
for one hashed-name vector the same way.

## The man pages (B2, B3), as documentation

Extracted by name from `openssh-10.0p2.tar.gz` (its signature checked
first), and nothing else from it:

| page | sha256 | read |
|---|---|---|
| `ssh.1` | `a9626bad0a33076acd1549d9bf3d8d2c0034004f5447cea57cf96f13375548ea` | SYNOPSIS, DESCRIPTION (the destination forms, the command joined by spaces), `-F -i -l -o -p -T -v`, EXIT STATUS; later: `-t`, AUTHENTICATION's known hosts paragraph and its no-command, pty and transparent-session paragraphs, FILES (`/etc/ssh/ssh_known_hosts`) |
| `ssh-keygen.1` | `d4053a38a1616d22eb6ea875696029c0ea1351b4d9218b94c48830c3eb206bf7` | DESCRIPTION, `-C -f -H -l -N -q -t -y`, FILES |
| `ssh_config.5` | `5b196bcd9b4f49f94ee903fede196e02035521fb21f9060a51030d1fd2d4eb34` | DESCRIPTION (first value wins), `Host`, `Match`, PATTERNS, the keyword list, and the entries of every keyword burrow takes; later: `GlobalKnownHostsFile`, `RequestTTY`, TOKENS' `%d` line (the home behind `~`: the manual names it the user's home directory and does not say where it comes from, which was measured) |
| `sshd.8` | `effa773e96d537f09df9ff54925a4d6f5cf7193b1e8667898f77f96290992e9c` | SSH_KNOWN_HOSTS FILE FORMAT (read again later: a match in either file is accepted); for B4, AUTHORIZED_KEYS FILE FORMAT's `command="command"` (`SSH_ORIGINAL_COMMAND`) and LOGIN PROCESS |

## The oracle, as a black box

`ssh -vvv` and `sshd -ddd`-level logs of the pinned build (their own debug
output, not their code), `ssh -V`, and `ssh-keygen -l` fingerprints. The
oracle's lists in `docs/MAP.md` were measured this way (`tools/oracle-probe`).
B2 and B3 measured the same way: the files `ssh-keygen` writes (their
layout by lengths and comparisons, never printing a key), its modes, its
`-y`, `-l`, `-H` and overwrite behaviour; what `ssh` prints and exits with
for each failure, the lines it appends to known_hosts, how it shows a
banner, and its exit code for a remote killed by a signal; and the order of
requests in `sshd`'s log.

## Organisation code

wolf-std at the pinned commit `5b3a59942b2ee69b99682544341ce8a12c984e9e`:
`std/x/crypto/{curve25519,chacha20,sha2}`, `std/net`, `std/fs`, `std/env`,
`std/base64`, `std/time` and `std/rand`'s header; for B2 and B3 also
`std/signal` (`wait_fds`), `std/list` and `std/os`. wolf-std's `sha2` was
read for wolf's 32-bit word idioms (organisation code, which the clean room
allows; its `hmac256` is RFC 2104's formula in eight lines). den's ssh
transport (`src/transport/ssh.lu`, `src/transport/channel.lu`) and its
live-ssh harness were read as the consumer, for the argv and environment
burrow must take; wolf-lang's `spec/02-memory-model.md` for the region
rules the session loop needs. The toolchain scripts and
the CI planner are adapted from scent, whose own came from aspen; each file
says so in its first lines.

## B4: den over burrow, GitHub, PAX

GitHub's published host keys, fetched on 2026-11-06 with curl (WebFetch
was not available), for the known_hosts line the GitHub and live rows hold
the server to (`ci/github-known-hosts`) and the published fingerprint:

| document | URL | sha256 as fetched | read |
|---|---|---|---|
| GitHub's meta API | `https://api.github.com/meta` | `b1a715e946da41b50439595a1a304dc1f8b2e553c3d9412290cacda4c93e3c4d` | `ssh_keys` (the `ssh-ed25519` line), `ssh_key_fingerprints.SHA256_ED25519`, the `git` address ranges (for PAX's `HostName`) |
| GitHub's SSH key fingerprints page | `https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints` | `cde337758c6d9dcfa0985f47f28057ff8cda84edae40e201a9ec6e53705ec3b4` | the published fingerprints and the `github.com ssh-ed25519` line, agreeing with the API |

The page and the API answer can change; the row holds the server to the
line committed here, and a changed key would fail it by name.

den, the consumer, at `ef0bb0c` (`burrow-den.toml`), read as the consumer's
code for the argv, the environment and the fixture shape burrow must meet:
`src/transport/ssh.lu`, `src/transport/channel.lu`,
`src/wiregit/command.lu` and `src/wiregit/service.lu` (how `--upload-pack=`
and `DEN_UPLOAD_PACK` select a service), `tools/ssh-test.py`,
`tools/ssh-peer.py` and `tools/check-ssh` (its ssh rows and their
wrappers), `den-oracle.toml`, README's "Wire protocols and transport
bounds", MAP's "SSH protocol boundary" and `notes/vc16-the-wire-porcelain.md`.
den's git is used only as its pinned binary, a black box (no git source or
documentation was needed). The destination forms and first-value-wins are
`ssh(1)` and `ssh_config(5)` as read for B2 and B3; nothing new was read there.

Options after the destination, and which of several port or user values
wins, were observed on the pinned `ssh` as a black box (`ssh -F none -G`,
which prints the configuration it would use and connects nowhere), not read
in any manual or source. The shapes, the results and the digests of the
scripts and logs are in `ci/cli-options-contract.json`.

Which of the lines burrow mirrors end in CR LF and which in LF, with stderr
a pipe, a file and a terminal, was observed on the pinned `ssh` as a black
box too, beside burrow, not read in any manual or source; the shapes, the
results and the digests are in `ci/line-endings-contract.json`.

den moved to `ac2332b` (den#65, which sends a plain ssh program word bare).
Read there, as the consumer's: `src/transport/ssh.lu` (`ssh_program`,
`ssh_argv`), `src/transport/channel.lu`, `CHANGELOG.md`,
`wolf-toolchain.toml` and `den-oracle.toml` (the git oracle's digest
unchanged), and `notes/vc22-the-smart-http-transport.md`'s ssh program
word section. The command `sshd` is sent is read through `sshd(8)`'s
`command=` option, the same copy of the page as above (its sha256
unchanged).

## B5: burrowd, the server for commands

The same RFC texts and the same `PROTOCOL` as above (their digests
unchanged), read again for the server's side of each: RFC 4252 §5 to §7
(the request as the server parses it, FAILURE's list, a user or service
that changes, the signed data the server verifies), RFC 4253 §4.2 (only the
server may send lines before its identification), §7.1 (negotiation with
the client's lists first), §8 (the server's signature on H), §10 and §11;
RFC 4254 §5 and §6 from the server's side (the window it grants, `exec`,
`env`, `exit-status` and `exit-signal`, the requests it refuses); RFC 8308
§2.4 (EXT_INFO after the first NEWKEYS) and §3.1 (`server-sig-algs`);
RFC 8709 §6 (the server's signature blob); `PROTOCOL` §1.9, §1.10 (strict
kex from the server's side: `kex-strict-s-v00@openssh.com`), §1.11, §2.1,
§2.2, §2.5 and §3.1.

One RFC is new on the list, fetched from rfc-editor.org on 2026-11-08, for
the client's address in the log line:

| document | sha256 of the text | read |
|---|---|---|
| RFC 5952, IPv6 address text representation | `c75e82c5f53bcec8148820fadf0d65935336ee2031fa6ce10504797ed4c1979d` | §4.1 leading zeros, §4.2 `::` (as long as possible, never for one group, the first on a tie), §4.3 lower case, §5 IPv4-mapped addresses |

The man pages, from the same signed `openssh-10.0p2.tar.gz` (its signature
checked again first), extracted by name:

| page | sha256 | read |
|---|---|---|
| `sshd.8` | `effa773e96d537f09df9ff54925a4d6f5cf7193b1e8667898f77f96290992e9c` (unchanged) | SYNOPSIS and the flags burrowd takes (`-D -E -e -f -g -h -o -p -q -T -t -V`), LOGIN PROCESS, AUTHORIZED_KEYS FILE FORMAT (every option, to take or refuse each by name), FILES (the modes `sshd` requires) |
| `sshd_config.5` | `9f499c39e00e92f05621c0b259f4d0b05d1cedf34b376fde31fa2787a0d1978c` | DESCRIPTION (first value wins), the keyword list (every keyword, so one burrowd lacks is refused as unsupported, not unknown), TOKENS (`%h`, `%u`, `%%`), and the entries and defaults of `AcceptEnv`, `AuthorizedKeysFile`, `HostKey`, `ListenAddress`, `LoginGraceTime`, `MaxAuthTries`, `MaxStartups`, `PermitRootLogin`, `PidFile`, `Port`, `RekeyLimit`, `StrictModes` and the keywords whose one value burrowd has |
| `ssh.1` | `a9626bad0a33076acd1549d9bf3d8d2c0034004f5447cea57cf96f13375548ea` (unchanged) | ENVIRONMENT (`SSH_CLIENT`, `SSH_CONNECTION`, `SSH_ORIGINAL_COMMAND` and the rest a session is given) |

The pinned `sshd` as a black box, beside burrowd in every server row: what
the pinned `ssh` prints and exits with against it for each refusal, its
KEXINIT's lists, `sshd -T`'s lines for the limits, its refusal of a host
key's mode, the environment a session is given (`env` inside the session),
`id` inside the session, the users of its processes (`ps`), and the
repositories git leaves through it. No `.c` or `.h` file was opened, of
OpenSSH or any other server.

Organisation code: wolf-std at the same pin, read for what a server can be
built from: `std/net` (`listen_with`, `accept`, `wait`; it has no peer
address, filed as
[wolf-std#140](https://github.com/wolffe-lang/wolf-std/issues/140)),
`std/process` (`fork`, `exec`, `pipe`, `set_ids`, `poll_core`),
`std/signal`, `std/fs` (`set_nonblock`, `write_some`, `info`), `std/env`
and `std/os/users`. On linux the client's address comes from
`/proc/net/tcp` and `tcp6` (their format measured from the files
themselves, in the pinned container) until that call exists. PAX at its trunk, for what B6 needs:
its kernel README and the notes on its set-ID,
credentials and init.

## Passwords from /etc/shadow (for B6)

RFC 4252, the same text as above (its sha256 unchanged), read again: §5 and
§5.1 (the methods list a FAILURE carries) and §8, the `password` method:
the request (FALSE and the password), the change request (TRUE, the old and
the new), SSH_MSG_USERAUTH_PASSWD_CHANGEREQ, and "the server MUST NOT allow
an expired password to be used".

The man pages, from the same signed `openssh-10.0p2.tar.gz` (its digest
checked again first), extracted by name:

| page | sha256 | read |
|---|---|---|
| `sshd.8` | `effa773e96d537f09df9ff54925a4d6f5cf7193b1e8667898f77f96290992e9c` (unchanged) | DESCRIPTION's paragraph on accounts that are not accessible: a locked account (a leading `!` on Linux) refused whatever the method, and `NP` for an account that keeps keys and not a password |
| `sshd_config.5` | `9f499c39e00e92f05621c0b259f4d0b05d1cedf34b376fde31fa2787a0d1978c` (unchanged) | `PasswordAuthentication` (default yes), `PermitEmptyPasswords` (no), `KbdInteractiveAuthentication`, `UsePAM` (no), `PermitRootLogin`, `MaxAuthTries`, `LoginGraceTime` |
| `ssh.1` | `a9626bad0a33076acd1549d9bf3d8d2c0034004f5447cea57cf96f13375548ea` (unchanged) | ENVIRONMENT: `SSH_ASKPASS` and `SSH_ASKPASS_REQUIRE` (`force`), how the rows give the pinned `ssh` a password from its environment |
| `ssh_config.5` | `5b196bcd9b4f49f94ee903fede196e02035521fb21f9060a51030d1fd2d4eb34` | `NumberOfPasswordPrompts` (3), `PreferredAuthentications`, `PasswordAuthentication`, `KbdInteractiveAuthentication` |

shadow(5), from Ubuntu 24.04's `passwd` package
(`passwd_4.13+dfsg1-4ubuntu3.2_amd64.deb`, sha256
`139b51228c8065eefa3051f649d8480eb986f1cf629448e49d2eaf9813318412`, from
the Ubuntu archive), the page itself sha256
`52c0c09aed98bdb56af7ea2a8497f9e1ffe90e2f0a920f8484cd887c381afdbc`: the
nine fields; a leading `!` locks the password; `!` or `*` is no password;
field 3's `0`; the maximum age; the inactivity period after which "no login
is possible for the user"; the account's expiry. A manual page, read as
documentation; no shadow-utils source.

crypt(5)'s `$7$` as wolf-std reads it (`std/x/crypto/passwd`'s
header). The unit vector `src/spass_test.lu` checks, and the equal-work
string in `src/spass`, were made by Ubuntu 24.04's crypt (libxcrypt
4.4.36, through python3's `crypt` module in the pinned image) run as a
black box.

Organisation code: wolf-std at `2411d868` (the std pin since burrowd's passwords):
`std/x/crypto/passwd` (`parse`, `verify_capped`, `hash`, `gen_salt`,
`cost`) and `std/x/crypto/scrypt` (`memory`). PAX at its trunk: its
`user/auth` (the `$7$` cost it ships, the cap, `/etc/shadow`'s rules) and
its note on them, for the strings burrowd is given there.

The pinned `sshd` as a black box, beside burrowd in every password row: the
lines the pinned `ssh` prints for a wrong password, root, a locked or
expired account, an empty or unset one, the tries and the grace; its
answer to a scripted change request; and that it checks `$y$` and a `$7$`
string past PAX's cost where burrowd refuses both by name. No `.c` or `.h`
file was opened, of OpenSSH or any other server.


## A shell with no pty (for the next PAX stick)

RFC 4254, the same text (sha256 `bfc727e9350067eaa49edeecc3d32f1e3518dd57cf3c36ceed02177156c5703f`,
read twice), from the server's side: §6.5's `shell` ("the user's default shell (typically
defined in /etc/passwd)") and "Only one of these requests can succeed per channel".

The man pages, from the same signed `openssh-10.0p2.tar.gz`, the same digests as above:

| page | read |
|---|---|
| `sshd.8` | DESCRIPTION (an interactive shell, or a command "via the user's shell using its -c option"); LOGIN PROCESS step 9; AUTHORIZED_KEYS FILE FORMAT's `command="command"` ("applies to shell, command or subsystem execution", `SSH_ORIGINAL_COMMAND`) |
| `sshd_config.5` | `PermitTTY`, `ForceCommand` (the user's login shell with `-c`; "applies to shell, command, or subsystem execution") |
| `ssh.1` | `-T` and `-t` |
| `ssh_config.5` | `RequestTTY` (`auto`: a TTY "when opening a login session") |

`argv[0]` with a leading `-` for a login shell, `SSH_ORIGINAL_COMMAND` under a forced command for a
shell request, and what the pinned `ssh` prints at a terminal when the pty is refused were measured
from the pinned `sshd` and `ssh` (tools/check-server's `session-shell`, `auth-forced-shell` and
`session-shell-pty`), black-box.

## One packet a turn

`ssh_config(5)`, the same page and digest as above: `ObscureKeystrokeTiming` (on by default: in a session that asked
for a pty, keystrokes sent at fixed intervals and fake packets for a while after typing stops). `PROTOCOL` §1.9, as
read for B1: `ping@openssh.com`, PING answered with PONG. The fake packets' kind, a PING every 20 ms, was measured
black box: a packet capture of the pinned client against burrowd, and the client with the option on and off.

## SetEnv

The man pages, from the same signed `openssh-10.0p2.tar.gz`, the same digests as above (`sshd_config.5`
`9f499c39e00e92f05621c0b259f4d0b05d1cedf34b376fde31fa2787a0d1978c`, `sshd.8`
`effa773e96d537f09df9ff54925a4d6f5cf7193b1e8667898f77f96290992e9c`):

| page | read |
|---|---|
| `sshd_config.5` | DESCRIPTION (first value wins unless noted; arguments in double quotes may hold spaces); `SetEnv` ("one or more environment variables to set in child sessions … as `NAME=VALUE`"; a quoted value; overriding "the default environment and any variables specified by the user via AcceptEnv or PermitUserEnvironment"); `AcceptEnv` (noted to accumulate, which `SetEnv` is not) |
| `sshd.8` | LOGIN PROCESS, step 5 (the basic environment) |

RFC 4254, the same text (sha256 `bfc727e9350067eaa49edeecc3d32f1e3518dd57cf3c36ceed02177156c5703f`): §6.4, `env`.

The pinned `sshd` as a black box, in the oracle container: `sshd -t` and `sshd -T` on each form of the line
(one line, two, quotes inside and around an argument, an empty value, a repeated name, a trailing `#`, names
with `-` and values with `=` and `#`, and the malformed forms: no `=`, no name, `none`, an unbalanced quote,
on the first line and on a later one), and `env` in a session with the line (the defaults, an accepted
`GIT_PROTOCOL`, `SSH_CONNECTION`, a forced command's `SSH_ORIGINAL_COMMAND`). `tools/check-server`'s
`config-setenv`, `session-setenv` and `session-setenv-forced` hold burrowd to those answers. No `.c` or `.h`
file was opened.

## A terminal for burrowd's sessions

RFC 4254, the same text (sha256 `bfc727e9350067eaa49edeecc3d32f1e3518dd57cf3c36ceed02177156c5703f`): §6.2
`pty-req`, §6.7 `window-change`, §6.9 signals again, §6.10 again, §8 the encoded terminal modes.

| document | sha256 of the text | read |
|---|---|---|
| RFC 8160, IUTF8 Terminal Mode in SSH | `65eefa2fbc0db6bb8c18046ead8bc3d23bdb2d71c67b753dd98ae9463b2f96a6` | §3, opcode 42 |

The man pages, from the same signed `openssh-10.0p2.tar.gz`, the same digests as above: `sshd(8)`'s LOGIN
PROCESS and AUTHORIZED_KEYS FILE FORMAT (`no-pty`, `pty`, `restrict`), `sshd_config(5)`'s `PermitTTY`,
`PrintMotd` and `PrintLastLog`, and `ssh(1)`'s `-t` and `-T`. POSIX's General Terminal Interface, `setsid`,
`posix_openpt`, `grantpt`, `unlockpt` and `ptsname`, for the design only.

Organisation code: wolf-std's sessions and ptys (`std/term`'s `open_pty`, `pty_name`, `set_size`, `attr`,
`set_attr`, `open_controlling`; `std/process`'s `lead_session`; its note `docs/sc81-sessions-and-ptys.md`) and
wolf-lang's note and spec text on `os_setsid`, each read as the toolchain's documentation; the note on PAX's pty
branch, for what PAX's kernel serves.

The pinned `ssh` and `sshd` as black boxes, in the oracle container (`notes/the-terminal/probe/sshd_pty.py`,
`sshd_pty_hold.py`; their output in `notes/the-terminal/evidence/linux-probes.log`): `ssh -tt` with and without TERM,
`-T`, a client's terminal of a given size and modes, a window change, Ctrl-C to a trap and to an exec'd
program, a full-screen program's size and key, the login shell at a terminal, a child left holding the pty
with and without SIGHUP ignored, 20000 lines before the end, the client's end of input with and without a
0x04 byte, the pty's defaults with stdin not a terminal, keys with `no-pty`, `restrict`, `restrict,pty` and
`pty,restrict`, and `PermitTTY no`; `sshd`'s own debug log beside them. No `.c` or `.h` file was opened, of
OpenSSH or any other server or terminal program.

## The interactive client (B8)

RFC 4254, the same text (sha256 `bfc727e9350067eaa49edeecc3d32f1e3518dd57cf3c36ceed02177156c5703f`), from the
client's side: §6.2 `pty-req`, §6.7 `window-change`, §8 the encoded terminal modes. RFC 8160, the same text, §3.

The man pages, extracted by name from the same signed `openssh-10.0p2.tar.gz` (their digests checked again, unchanged:
`ssh.1` `a9626bad0a33076acd1549d9bf3d8d2c0034004f5447cea57cf96f13375548ea`, `ssh_config.5`
`5b196bcd9b4f49f94ee903fede196e02035521fb21f9060a51030d1fd2d4eb34`):

| page | read |
|---|---|
| `ssh.1` | ESCAPE CHARACTERS; `-e`, `-t`, `-T` |
| `ssh_config.5` | `EscapeChar`, `RequestTTY`, `ObscureKeystrokeTiming` |

Organisation code: wolf-std's `std/term` (`mode`, `set_mode`, `raw_bytes`, `restore_at_exit`, `size`, `attr`) and
`std/signal` (`listen`, `poll`, `wait_fds`, `resize`), each read as the toolchain's documentation.

The pinned `ssh` as a black box, in the oracle container, through `tools/check-session`'s terminal rows: each client
the session leader of a pty of the row's own, against the pinned `sshd`, the transcripts compared byte for byte (the
`pty-req` a scripted server records, from the same terminal, for the modes and their order; the closing line written
after the terminal is restored, `closed.\r\r\n`, and after `~.` while still raw, `closed.\r\n`), and `~?`'s
lines, of which burrow prints the ones for the escapes it takes.
The probes for burrowd's terminal (above), for `-tt` when the pty is refused (`PTY allocation request failed on channel 0`, 255, the command
never run), and `tty-refused` for `-t`, `-tt`, `-t` with no command and a login shell by default. The pinned
`ssh`'s keystroke timing, through a relay that timestamps every chunk the client writes, ten keys at fixed gaps,
five runs each of the default, `no` and `interval:80`: a 36-byte packet every 20 ms (or 80) from the first key, which
goes at once, PINGs of the same size on ticks with no key, for 1.3 to 3.1 s after the last; with `no`, each key at
once and nothing after. No `.c` or `.h` file was opened, of OpenSSH or any other client or terminal program.

## The client's version line, and the release path

`ssh(1)` from the same signed `openssh-10.0p2.tar.gz` (`ssh.1`
`a9626bad0a33076acd1549d9bf3d8d2c0034004f5447cea57cf96f13375548ea`, unchanged): `-V`, "Display the version number
and exit". What the pinned `ssh -V` prints was measured as a black box, in the oracle container, through
`tools/check-session`'s `cli-version`: one line on stderr, nothing on stdout, exit 0, alone and with a destination
nothing listens on after it.

Organisation code: the formula repository's (wolffe-lang/homebrew-wolf) shared release workflows
(`tool-release.yml`, `tool-public-smoke.yml`) and its `tools/tool-release` and `tools/release-adapter`, at the
pinned commit `183a4e18e63bb1f21cd41a74ff63cb848bc89094`, and the other wolf tools' callers of them, read as the
release path's documentation. No `.c` or `.h` file was opened, of OpenSSH or any other client.

## The post-quantum warning

A newer OpenSSH client than the pinned one, as a black box against burrowd: macOS's `/usr/bin/ssh`,
`OpenSSH_10.2p1, LibreSSL 3.3.6`, through `tools/check-server-local`'s harness (its scratch HOME and keys), one
command with stderr a pipe: the three warning lines it prints, and none under `-o WarnWeakCrypto=no-pq-kex`. Its
`ssh_config(5)` as installed with it: `WarnWeakCrypto`. The pinned 10.0p2's `ssh_config.5` (digest above) has no
such keyword. No `.c` or `.h` file was opened.

## The changed-key banner, line endings, and later config lines

The pinned `ssh` as a black box, in the oracle container, through two probes that load `tools/check-session` for
its `sshd`, keys and system file: the changed-key banner for another key in the user's file (on line 1, on line 3,
on lines 2 and 4), in the system file, in both, hashed, under `accept-new` and `StrictHostKeyChecking=no` (one
`Offending ED25519 key in FILE:LINE` line, naming the last such line read, the user's files read before the
system's; no hint follows); and each of its own lines with stderr a pipe and a file (connect refused and timed out,
the banner timeout, the host-key lines and banners, `Permission denied`, the pseudo-terminal line: CR LF on both,
but for the fingerprint's lead-in, which ends in LF); and its command-line and config-file refusal lines with
stderr a pipe and a file (getopt's two lines and every keyword line in CR LF, `-p`'s `Bad port` and the usage in
LF, the keyword lines' own text). The pinned `sshd -t` as a black box on files whose second line
of a keyword is malformed, and on the same files with a well-formed second line. No `.c` or `.h` file was opened.

## Login records

utmp(5) (man-pages 6.19): the record's layout on x86-64 glibc (384 bytes, 32-bit time and session), its kinds,
utmp's slots by `ut_id`, a logout in wtmp as DEAD_PROCESS with no user. OpenSSH's `sshd` as a black box: 9.6p1
in a container of Ubuntu 24.04.5 first, then the pinned `sshd` through the rows: the records it wrote to
`/var/run/utmp`, `/var/log/wtmp` and `/var/log/btmp` for a shell and a command at a terminal (`-tt`), a command
with no pty, a session whose client was killed, a wrong password for an account and for a name no account has,
read back with util-linux's `utmpdump` and byte by byte. No `.c` or `.h` file was opened, of OpenSSH, glibc's
utmp code or any login program.
