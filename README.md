# pcloud-rs

A pure-Rust pCloud client: a command-line tool, `pcloud-rs`, for Linux and
Windows, and a FUSE daemon, `pcloud-rs-fuse`, that mounts your pCloud Drive on
Linux. Both support
pCloud Crypto (the Crypto Folder) on the client side: file and folder names
and file contents are decrypted and encrypted locally, and the passphrase
never leaves your machine.

pcloud-rs is intended as a replacement for the legacy C++ console client
`pcloudcc`.

- Every crate in the workspace is `#![forbid(unsafe_code)]`.
- No libfuse, no OpenSSL and no libdbus: the FUSE protocol is spoken directly
  over `/dev/fuse` (mounting through `fusermount3`), TLS is provided by
  rustls, and the OS keyring is reached through pure-Rust backends.
- The Crypto Folder passphrase can be typed at a prompt, kept in the OS
  keyring, sealed with a TPM2 as a systemd credential, or read from a file;
  `pcloud-rs crypto sources` shows what this machine supports.
- Connections are paced, kept open and retried with backoff, with defaults
  taken from a full-speed test against pCloud; see
  [Network behaviour](#network-behaviour).
- The command-line tool runs on Linux and Windows. The FUSE mount daemon
  `pcloud-rs-fuse` is Linux-only.

> **Unofficial.** pcloud-rs is a community project. It is not affiliated with
> or endorsed by pCloud AG. See the [disclaimer](#disclaimer).

## Contents

- [Workspace](#workspace)
- [Features](#features)
  - [Network behaviour](#network-behaviour)
- [Requirements](#requirements)
- [Build and install](#build-and-install)
  - [Download prebuilt binaries](#download-prebuilt-binaries)
  - [Install on Windows](#install-on-windows)
- [Usage](#usage)
  - [Crypto Folder passphrase](#crypto-folder-passphrase)
- [Tests](#tests)
- [Changelog](CHANGELOG.md)
- [Security notes](#security-notes)
- [Disclaimer](#disclaimer)
- [License](#license)

## Workspace

| Crate | Kind | Contents |
|---|---|---|
| [`pcloud-core`](crates/pcloud-core) | library | pCloud binary API ("binapi") protocol over TLS, authentication, Crypto Folder cryptography, and the high-level operations used by both programs |
| [`pcloud-cli`](crates/pcloud-cli) | binary `pcloud-rs` | The command-line client |
| [`pcloud-fuse`](crates/pcloud-fuse) | binary `pcloud-rs-fuse` (and a library) | The FUSE mount daemon; [`dist/pcloud-rs.service`](crates/pcloud-fuse/dist/pcloud-rs.service) is a systemd user unit template |

[`tools/cvectors`](tools/cvectors) generates known-answer test vectors from
pCloud's C implementation (see [Tests](#tests)).

## Features

### Login

- Log in over TLS with your pCloud e-mail address and password, including
  two-factor authentication: a code from your authenticator app (or one that
  pCloud sends you), or a recovery code with `--recovery-code`.
  `--trust-device` asks pCloud to trust this device for 2FA.
- The password and 2FA codes are read from the terminal only, never from
  command-line arguments or environment variables. The prompts are
  `pCloud Email: `, `Password: ` (hidden) and `2FA: ` (or `Recovery Code: `);
  2FA codes are short-lived and are echoed to avoid typos.
- Only the resulting login token is stored, in the state directory (directory
  mode 0700, files 0600, atomic writes), together with a random device id and
  the API host to use. Accounts in another region are redirected to their API
  host automatically.
- pcloud-rs keeps its own state and never reads the legacy client's
  `~/.pcloud` database.

### Command-line client: `pcloud-rs`

| Command | Description |
|---|---|
| `login [--username EMAIL] [--recovery-code] [--trust-device]` | Log in interactively and save the login token. |
| `status` | Show the account (e-mail, user id), quota, whether Crypto is set up, and the API host. |
| `ls [PATH] [-l]` | List a folder (default `/`), folders first. `-l` adds the type, `E` for encrypted entries, the size and the modification time (Unix seconds). |
| `stat PATH` | Show the metadata of a file or folder: id, type, size, encrypted size, encryption, modification time. |
| `hash PATH` | Print the SHA-256 of a remote file's plaintext, in `sha256sum` format. |
| `hash --batch LIST [--concurrency N]` | Print the SHA-256 of every file named in `LIST`, one remote path per line (`-` reads the list from stdin), in one process. |
| `get REMOTE LOCAL [--force]` | Download a file (`-` writes it to stdout). Refuses to overwrite an existing local file without `--force`, and refuses to write into `~/pCloudDrive` or another pCloud FUSE mount. |
| `crypto status` | Show whether Crypto is set up and subscribed for the account. |
| `crypto check` | Unlock the Crypto Folder with the passphrase from `--crypto-pass-source`, verify the key pair, lock it again, and show which source was used. |
| `crypto sources` | Show the four passphrase sources, which of them are available here, which one `auto` would use, and whether a TPM2 can seal the passphrase for systemd. Never shows a passphrase. |
| `crypto keyring set [--no-confirm]` | Ask for the passphrase (`Crypto Passphrase: `, then `Confirm Crypto Passphrase: ` unless `--no-confirm`) and store it in the OS keyring. |
| `crypto keyring status` | Show whether the OS keyring holds a passphrase (never prints it). |
| `crypto keyring delete` | Remove the passphrase from the OS keyring. |
| `mkdir PATH [-p]` | Create a folder. `-p` creates missing parents and accepts an existing folder. Inside the Crypto Folder every new folder gets a fresh key and an encrypted name. |
| `mv SRC DST [--replace]` | Move or rename a file or folder. `DST` is the new path, or an existing folder (or a path ending in `/`) to move into. Never crosses the Crypto Folder boundary. `--replace` allows replacing an existing destination file, never a folder. |
| `put LOCAL REMOTE [--force]` | Upload a local file, encrypted when the destination is inside the Crypto Folder, keeping its modification time. `REMOTE` may be an existing folder or end in `/`. Refuses to overwrite an existing remote file without `--force`. |
| `rm PATH --allow-delete --yes` | Delete a file. Refused unless both flags are given. |
| `rmdir PATH --allow-delete --yes` | Delete an empty folder (never recursive). Refused unless both flags are given. |
| `batch-mv PLAN [--apply] [--replace] [--journal PATH]` | Run a `src<TAB>dst` move plan. A dry run unless `--apply` is given. |
| `verify MANIFEST [--base FOLDER] [--concurrency N]` | Check remote files against a SHA-256 manifest (reads only). |

Remote paths are absolute (`/Documents/report.pdf`); inside the Crypto Folder
you use the decrypted names. `..` is not supported.

Global options, accepted before or after the command:

| Option | Meaning |
|---|---|
| `--json` | Machine-readable JSON output on stdout; errors are printed as `{"error": "..."}`. |
| `-v`, `-vv` | Log at info or debug level to stderr. `RUST_LOG` overrides the filter. Secrets are never logged. |
| `--state-dir DIR` | State directory (default `$XDG_STATE_HOME/pcloudcc-rs`, or `~/.local/state/pcloudcc-rs`). |
| `--crypto-pass-source SOURCE` | Where the Crypto Folder passphrase comes from: `auto` (default), `prompt`, `keyring`, `systemd` or `file`. See [Crypto Folder passphrase](#crypto-folder-passphrase). |
| `--crypto-pass-file FILE` | Plaintext passphrase file for `--crypto-pass-source file` or `auto` (default `~/.pcloud_crypto_pass`), read only when unlocking. |
| `--rate-limit N` | Maximum API requests per second (default 20, `0` = unlimited). |
| `--connect-rate N` | Maximum new connections per second (default 10, `0` = unlimited), counted across all `pcloud-rs` processes that use the same state directory. |
| `--connect-timeout SECS` | Seconds allowed for connecting, TCP connect plus TLS handshake, before a new connection is tried (default 20, `0` = no limit). |
| `--read-timeout SECS` | Seconds to wait for data from the server before a connection counts as dead (default 60, `0` = no limit). |
| `--retries N` | How many times a failed attempt is repeated (default 5, `0` = never). |
| `--host HOST` | Use this binapi host instead of the saved or default one. |

The last five options before `--host` can also be set with environment
variables; see [Network behaviour](#network-behaviour).

More detail:

- **Verified downloads.** `get`, `hash` and `verify` check everything they
  read: Crypto Folder files are authenticated sector by sector, and plain
  files are compared with pCloud's server-side checksum. `get` writes to a
  temporary `.NAME.pcloud-rs.part` file next to the destination and renames it
  into place only when the download is complete.
- **Verified uploads.** After `put`, the stored object is compared with
  pCloud's checksum of what was sent (for an encrypted upload for which pCloud
  reports no checksum, its size and metadata are checked). Files over 8 MiB
  are uploaded in 4 MiB chunks. Overwriting an encrypted file keeps its file
  key, as the official client does.
- **`batch-mv`.** The plan has one `src<TAB>dst` pair of absolute remote paths
  per line; blank lines and `#` comments are ignored, and duplicate sources or
  destinations are rejected before anything runs. `dst` is the new path, or an
  existing folder (or a path ending in `/`) to move into. Without `--apply`
  this is a dry run that sends only read requests. With `--apply`, the moves
  run one at a time and are recorded in an append-only JSON-lines journal
  (default `PLAN.journal.jsonl`, mode 0600, synced after every record), and
  the run stops at the first failure. Running the same plan again skips the
  completed entries; an entry interrupted by a crash is reconciled by checking
  where the item is now.
- **`hash --batch`.** `LIST` has one absolute remote path per line; blank
  lines and `#` comments are ignored, and `-` reads the list from stdin. One
  process hashes all the files over a few kept-open connections, up to
  `--concurrency` (1 to 4, default 4) at a time, so a file no longer costs a
  new process and a new connection. Each result is printed as soon as its
  file is done: a `sha256sum` line on stdout (the output is a manifest that
  `verify` accepts), or with `--json` one JSON object per line. A file that
  fails is reported on stderr, or with `--json` as an object with an `error`
  field, and the exit code is then 8. The list is read as the work proceeds,
  so another program can write paths to stdin and read the results as they
  come. With `--concurrency 1` the results are in the order of the list.
- **`verify`.** The manifest can be `sha256sum` output (`HASH  path` or
  `HASH *path`, including its escaping of unusual names) or tab-separated
  `path<TAB>sha256` or `path<TAB>size<TAB>sha256` lines; blank lines and `#`
  comments are ignored. Relative paths are resolved against `--base`
  (default `/`). Up to `--concurrency` files (1 to 4, default 4) are hashed in
  parallel, and each one is reported as `OK`, `MISMATCH` or `ERROR`.

### FUSE drive: `pcloud-rs-fuse`

`pcloud-rs-fuse [OPTIONS] [MOUNTPOINT]` mounts pCloud Drive, including the
decrypted Crypto Folder, and serves it in the foreground until it receives
SIGTERM, SIGINT, SIGHUP or SIGQUIT, or is unmounted.

| Option | Default | Meaning |
|---|---|---|
| `MOUNTPOINT` | `$HOME/pCloudDrive` | An existing directory that is not already mounted. |
| `--read-only` | off | Mount read-only. |
| `--no-crypto` | off | Leave the Crypto Folder locked: no passphrase is looked up, and everything inside the Crypto Folder returns `EACCES`. |
| `--cache-mb MIB` | `64` | Size of the in-memory read cache; `0` disables the cache and readahead. |
| `--cache-ttl SECS` | `5` | Seconds that folder listings and attributes are cached (0 to 3600). Can also be set with `PCLOUD_RS_CACHE_TTL`. |
| `--crypto-pass-source SOURCE` | `auto` | Where the Crypto Folder passphrase comes from, as for `pcloud-rs`. The prompt is shown only at startup, when stdin is a terminal. |
| `--crypto-pass-file FILE` | `~/.pcloud_crypto_pass` | Plaintext passphrase file for `--crypto-pass-source file` or `auto`. |
| `--state-dir DIR` | as for `pcloud-rs` | State directory with the saved login. |
| `--rate-limit N` | `50` | Maximum API requests per second (`0` = unlimited). |
| `--connect-rate N` | `10` | Maximum new connections per second (`0` = unlimited), shared with every `pcloud-rs` command that uses the same state directory. |
| `--connect-timeout SECS` | `20` | Seconds allowed for connecting, TCP connect plus TLS handshake (`0` = no limit). |
| `--read-timeout SECS` | `60` | Seconds to wait for data from the server before a connection counts as dead (`0` = no limit). |
| `--retries N` | `5` | How many times a failed attempt is repeated (`0` = never). |
| `--host HOST` | saved host | Override the binapi host. |
| `-v`, `-vv` | | More logging to stderr. Secrets are never logged. |

How it behaves:

- **Startup.** It refuses a mount point that is missing, is not a directory,
  is already mounted (for example by `pcloudcc`) or is a stale FUSE mount. It
  then loads the saved login (run `pcloud-rs login` first), checks the
  account, unlocks the Crypto Folder unless `--no-crypto` is given (asking
  `Crypto Passphrase: ` on the terminal if that is the source it uses), and
  mounts with `nosuid`, `nodev`, `auto_unmount` and the file system name
  `pCloud.fs`. Only the user who mounted the drive can access it.
- **Live view, no local database.** Listings and attributes are cached in
  memory for 5 seconds, so changes made elsewhere show up shortly. File
  contents are fetched on demand. Once the cache has expired, every file
  that is asked about costs one request. A walk over a folder with thousands
  of entries is therefore much faster with a longer `--cache-ttl`, for
  example 60. The price is that changes made elsewhere show up that much
  later, and that the cache uses more memory.
- **Reads** fetch 512 KiB blocks on demand (Crypto Folder data is
  authenticated before it is returned) and keep them in a bounded in-memory
  LRU cache (`--cache-mb`), with sequential readahead of up to 4 MiB.
- **Writes** are buffered locally and uploaded (encrypted inside the Crypto
  Folder) when the file is closed or fsynced; `close()` returns the result of
  the upload. The first write to an existing file loads its current content
  (verified), unless the file was opened with `O_TRUNC`. A buffer stays in
  memory up to 8 MiB per file and then moves to an unnamed temporary file
  (mode 0600) in `STATE_DIR/spool`. A new file appears on pCloud when it is
  first closed, so `touch` creates an empty file.
- **Supported:** create, read, write, truncate, `mkdir`, `rmdir` (empty
  folders only), unlink, rename (also over an existing file or an empty
  folder; `RENAME_NOREPLACE` is honoured), setting a file's modification time,
  and `statfs` (`df` shows the account quota). `chmod` and `chown` succeed
  without effect; files appear as mode 0644 and folders as 0755, owned by you.
- **Not supported:** symbolic and hard links, device nodes and FIFOs, extended
  attributes, and changing folder timestamps.
- **pCloud's rules apply.** A rename across the Crypto Folder boundary fails
  with `EXDEV`, as between two file systems (`mv` then falls back to copy and
  delete). The root, the Crypto Folder root, public folders and backup folders
  cannot be renamed or removed, and nothing can be moved into or out of a
  backup folder (`EPERM` or `EACCES`). Removing a non-empty folder fails with
  `ENOTEMPTY`, and data that fails its integrity check returns `EIO`.
- **Locked Crypto Folder.** If unlocking fails at startup (for example no
  passphrase source, or a wrong passphrase), the drive is still mounted, with
  the Crypto Folder locked: everything inside it returns `EACCES`. After a
  temporary failure such as a network error or an OS keyring that cannot be
  reached yet, unlocking is retried on access at most every 30 seconds
  (without prompting); after a permanent one, fix the cause and restart the
  daemon.
- **Stopping.** On a signal the mount is detached at once. The daemon then
  waits up to 20 seconds, but only for files that are still open for writing
  (closing them uploads them); a second signal ends the wait. Changes are
  committed only on close or fsync, never half-written: changes that are not
  committed when the wait ends are lost (and logged as an error), and pCloud
  keeps the last committed version. After a clean unmount, including an
  external `fusermount3 -u`, the exit code is 0.

### Network behaviour

pCloud's API servers refuse connections that arrive too quickly, and now and
then they accept a connection and never answer it. A full-speed test against
pCloud on 2026-12-31 (many `pcloud-rs` commands in parallel, each with its own
connection) showed three ways in which a call can fail before its request is
even sent:

| What happened | When |
|---|---|
| New connections were refused (`Connection refused`). | Above roughly 30 to 50 new connections per second. 4 and 8 commands in parallel (13 to 14 new connections per second) ran clean, 16 (27 per second) had one burst of 9 failures, and 32 (about 55 per second) were refused after about 5 seconds. |
| A connection was accepted, but its TLS handshake was never answered. | About one call in 3,000, at any load. The first TLS packet was re-sent for 150 seconds without a reply. The next attempt succeeded every time. |
| The TLS handshake was reset (`Connection reset by peer`). | With about 110 connections open at once. |

Before version 0.3.1 a refused or reset connection failed a call after two
quick retries (and a change, such as an upload or a move, at once), and an
unanswered handshake held a call up for 180 seconds. Both programs now handle
all three, with defaults chosen from that test:

- **Connect timeout.** One connection attempt, TCP connect plus TLS
  handshake, gets 20 seconds in total. Then it is dropped and a new
  connection is tried. A healthy connection is up in well under a second, so
  20 seconds leaves room for a slow line. The name lookup before it is done
  by the system resolver, which has its own timeouts.
- **Retries with backoff and jitter.** A connection that is refused, reset or
  not answered while connecting is tried again up to 5 times. The pauses
  double (0.5, 1, 2, 4 and 8 seconds) and each one is shortened at random by
  up to half, so that commands which failed together do not come back
  together. A read-only request whose connection breaks later is retried in
  the same way. The first retry of a call is logged as a warning; `-vv` shows
  the others.
- **Changes are sent once.** An upload, move or delete is retried only
  while connecting, when nothing has been sent yet. Once the request may have
  reached pCloud it is not repeated, because pCloud may have carried it out.
  One exception is unchanged from earlier versions: a kept-open connection
  that turns out to be dead before any part of the reply arrived.
- **A cap on new connections.** At most 10 new connections are opened per
  second, evenly spaced. That is below the 13 to 14 per second that ran
  clean in the test, and well under the rate at which pCloud starts to
  refuse them. The cap is shared by every `pcloud-rs` and `pcloud-rs-fuse`
  process that uses the same state directory, through the small file
  `STATE_DIR/connect.slot`, because each command opens its own connection
  and it is the total that pCloud limits. Commands that have to wait for
  their turn do so silently (at most a minute; `-vv` shows it). This cap is
  separate from `--rate-limit`, which limits requests.
- **Kept-open connections.** Within one process, connections stay open and
  are reused: the mount keeps up to 8, and `verify` and `batch-mv` handle
  many files over a few connections. Only a new connection counts against
  the cap.
- **Read timeout.** A call gives up on a connection when no data has arrived
  for 60 seconds (180 before). The limit applies to each wait for data, so a
  large download that keeps delivering data is never cut off, however long
  it takes. The reply to a change is given at least 180 seconds whatever the
  setting, as before: committing a large upload can take a while, and a
  change that timed out cannot safely be repeated.

Each setting has an option and an environment variable. The option wins, and
both programs read the same variables:

| Option | Environment variable | Default | Meaning |
|---|---|---|---|
| `--connect-timeout SECS` | `PCLOUD_RS_CONNECT_TIMEOUT` | `20` | Seconds allowed for one connection attempt, TCP connect plus TLS handshake. `0` = no limit. |
| `--read-timeout SECS` | `PCLOUD_RS_READ_TIMEOUT` | `60` | Seconds to wait for data before a connection counts as dead. `0` = no limit. Replies to changes get at least 180. |
| `--retries N` | `PCLOUD_RS_RETRIES` | `5` | How many times a failed attempt is repeated. `0` = never. |
| `--connect-rate N` | `PCLOUD_RS_CONNECT_RATE` | `10` | New connections per second, across all processes that share the state directory. `0` = unlimited. |
| `--rate-limit N` | `PCLOUD_RS_RATE_LIMIT` | `20` for `pcloud-rs`, `50` for `pcloud-rs-fuse` | API requests per second within one process. `0` = unlimited. |

```sh
pcloud-rs --retries 8 --connect-timeout 10 ls /Photos   # for one command
export PCLOUD_RS_CONNECT_RATE=5                         # for every command in this shell
```

For the systemd unit, add a line such as
`Environment=PCLOUD_RS_RETRIES=8` to its `[Service]` section. A value that is
not a whole number is a usage error (exit code 2), also when it comes from a
variable. With `-vv`, both programs log the values in effect in a line that
starts with `network settings`.

When a call gives up, the message says what failed and how often it was
tried, for example:

```text
pcloud-rs: cannot connect to binapi.pcloud.com: Connection refused (os error 111) (gave up after 6 attempts)
pcloud-rs: TLS handshake with binapi.pcloud.com timed out: not completed within 20 s (gave up after 6 attempts)
```

If you run many commands in parallel (for example with `xargs -P`), the
shared cap keeps them under pCloud's limit, so no more than 10 commands per
second get going. (`--connect-rate 13` gives the speed that ran clean in the
test.) Each command also costs about 0.13 CPU seconds just to
start, for the TLS handshake and for unlocking the Crypto Folder. For many
files it is cheaper to let one process do the work over kept-open
connections: `verify` checks a whole manifest, `hash --batch` hashes a whole
list, and `batch-mv` runs a whole plan.

### Crypto Folder

- **Unlocking.** The account's RSA key pair is downloaded at every unlock. The
  private key is decrypted locally with a key derived from your passphrase
  (PBKDF2-HMAC-SHA512 with 20,000 iterations and a 64-byte salt, then
  AES-256-CTR) and checked against the public key. The passphrase is never
  sent anywhere.
- **Names.** File and folder names inside the Crypto Folder are decrypted for
  display, and encrypted with the destination folder's key whenever you
  create, upload, rename or move something.
- **Contents.** Files are decrypted and authenticated per 4 KiB sector
  (AES-256-CBC with ciphertext stealing, HMAC-SHA512), and a hash tree over the
  sector authenticators is checked up to a master record, so every byte that
  is returned has been verified. Uploads are encrypted while streaming, in the
  same file format as pCloud's C client. New folders and files get fresh
  random keys, which are wrapped with your RSA public key (RSA-OAEP).
- **Keys** of folders and files are cached in memory only, for at most
  10 minutes (folders) or 5 minutes (files) and at most 1024 of each, and are
  zeroized when dropped.
- **Compatibility** of the name cipher, the sector cipher, the file layout,
  the key derivation and the codecs is checked against known-answer vectors
  generated from pCloud's C implementation.
- Moves between the Crypto Folder and the rest of the drive are refused.

### Safety and secret hygiene

- **Command allowlists.** Every pCloud API command must be on an explicit
  allowlist (read-only, write or delete), which is checked before anything is
  sent. Deleting also requires an explicit confirmation in the code, which the
  CLI only gives when both `--allow-delete` and `--yes` are present. pCloud's
  recursive folder delete is not used at all.
- **Careful changes.** Changes are sent one at a time. A change is retried
  only when a reused keep-alive connection failed before any byte of a reply
  arrived, so a retry never repeats a change that the server may already have
  made.
- **Protected folders.** The root, the Crypto Folder root, public folders and
  backup folders are never moved, renamed or deleted, and nothing is moved
  into or out of a backup folder. The CLI never overwrites anything unless you
  ask for it (`--force`, `--replace`), and never replaces a folder.
- **Secrets stay secret.** Passwords, tokens, passphrases, keys and 2FA codes
  are held in buffers that are zeroized when dropped, and their `Debug` output
  is `[REDACTED]`. Request parameters are logged by name only, error messages
  carry no secret material, and panic messages never print their payload. The
  tests run a full login, unlock, download, upload, move and delete with trace
  logging and check that no secret and no file content appears in the output.
- **Plaintext is wiped.** The daemon zeroes its read cache blocks and write
  buffers when it releases them.
- **No core dumps.** The systemd unit sets `LimitCORE=0`.
- **Minimal identity.** At login, pcloud-rs sends a fixed device name
  (`pcloudcc-rs (Linux)`), its version, a random device id and the kernel
  release, but not your hostname.
- Release builds keep integer overflow checks enabled.

## Requirements

- Linux, for both `pcloud-rs` and `pcloud-rs-fuse`. On Windows, only the
  command-line tool `pcloud-rs` is supported; `pcloud-rs-fuse` is Linux-only.
- Rust 1.89 or newer, for example installed with rustup.
- A C compiler such as gcc or clang. It serves as the linker and builds
  `ring`, the cryptography backend of rustls. No D-Bus, Secret Service or
  OpenSSL development packages are needed.
- The system's CA certificates (for example the `ca-certificates` package):
  pCloud's TLS certificate is verified against the system trust store.
- For `pcloud-rs-fuse`: FUSE 3, that is `/dev/fuse` and `fusermount3`
  version 3.15 or newer (`fusermount3 -V` shows it; it is usually in a package
  named `fuse3`). The daemon mounts with `auto_unmount` but without
  `allow_other`, which older helpers do not support for users other than root.
  No libfuse development files are needed.
- Optional, for the passphrase sources: a Secret Service provider (GNOME
  Keyring, KWallet or KeePassXC) in your desktop session for
  `--crypto-pass-source keyring` on Linux (Windows uses Credential Manager);
  `systemd-creds` (systemd 250 or newer), a TPM 2.0 and the tpm2-tss
  libraries for a TPM2-sealed systemd credential. `pcloud-rs crypto sources`
  checks all of this.

## Build and install

### Download prebuilt binaries

Each [release](https://github.com/ZeusForge/pcloud-rs/releases/latest) has
prebuilt archives and Windows installers, so you do not need Rust to install
them:

| Platform | File | Contents |
|---|---|---|
| Linux x86\_64 | `pcloud-rs-<tag>-x86_64-unknown-linux-gnu.tar.gz` | `pcloud-rs`, `pcloud-rs-fuse`, `pcloud-rs.service`, `README.md`, `LICENSE` |
| Linux ARM64 | `pcloud-rs-<tag>-aarch64-unknown-linux-gnu.tar.gz` | `pcloud-rs`, `pcloud-rs-fuse`, `pcloud-rs.service`, `README.md`, `LICENSE` |
| Windows x86\_64 | `pcloud-rs-<tag>-x86_64-pc-windows-msvc-setup.exe` | Installer for `pcloud-rs.exe`, `README.md`, `LICENSE` |
| Windows ARM64 | `pcloud-rs-<tag>-aarch64-pc-windows-msvc-setup.exe` | Installer for `pcloud-rs.exe`, `README.md`, `LICENSE` |
| Windows x86\_64 | `pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip` | `pcloud-rs.exe`, `README.md`, `LICENSE` |
| Windows ARM64 | `pcloud-rs-<tag>-aarch64-pc-windows-msvc.zip` | `pcloud-rs.exe`, `README.md`, `LICENSE` |

Every archive and installer has a matching `.sha256` file, and
`SHA256SUMS.txt` lists the SHA-256 of all of them. The FUSE mount daemon
`pcloud-rs-fuse` is Linux-only, so the Windows downloads contain only the
command-line tool `pcloud-rs.exe`.

**Linux.** Download the archive for your CPU (`uname -m` prints `x86_64` or
`aarch64`) and its checksum from the
[latest release](https://github.com/ZeusForge/pcloud-rs/releases/latest), then
verify, extract and install:

```sh
# Replace <tag> and <target> with the names of the files you downloaded.
sha256sum -c pcloud-rs-<tag>-<target>.tar.gz.sha256
tar -xzf pcloud-rs-<tag>-<target>.tar.gz
cd pcloud-rs-<tag>-<target>
mkdir -p ~/.local/bin
install -m 0755 pcloud-rs pcloud-rs-fuse ~/.local/bin/
```

Make sure `~/.local/bin` is on your `PATH`. The included `pcloud-rs.service`
is a systemd user unit template; see
[Run as a systemd user service](#run-as-a-systemd-user-service).

### Install on Windows

Use the `x86_64` downloads on x86\_64 PCs and the `aarch64` ones on ARM64 PCs
(for example Snapdragon devices). None of the three ways below needs
administrator rights.

**1. Installer.** Download
`pcloud-rs-<tag>-x86_64-pc-windows-msvc-setup.exe` (or
`pcloud-rs-<tag>-aarch64-pc-windows-msvc-setup.exe`) from the
[latest release](https://github.com/ZeusForge/pcloud-rs/releases/latest) and
double-click it. With *Install for me only* (the default) it installs into
`%LOCALAPPDATA%\Programs\pcloud-rs` and adds that folder to your user `PATH`;
*Install for all users* needs administrator rights and uses Program Files and
the system `PATH` instead. Uninstall it in Settings > Apps, which also removes
the `PATH` entry. For an unattended install, run it with `/VERYSILENT`.

> Windows SmartScreen may show "Unknown publisher" because the installer is
> not code-signed; choose **More info** > **Run anyway**.

**2. PowerShell one-liner.** In PowerShell (Windows PowerShell 5.1 or
PowerShell 7):

```powershell
irm https://raw.githubusercontent.com/ZeusForge/pcloud-rs/main/install.ps1 | iex
```

It picks the x86\_64 or ARM64 `.zip` of the latest release, verifies its
SHA-256 against the release's `.sha256` file before extracting it, copies
`pcloud-rs.exe` into `%LOCALAPPDATA%\Programs\pcloud-rs` and adds that folder
to your user `PATH`. Run it again to update. To pick a version or folder with
the one-liner, set `$env:PCLOUD_RS_VERSION` (for example to `v0.3.0`) or
`$env:PCLOUD_RS_INSTALL_DIR` first. Or download the script and pass
`-Version` and `-InstallDir`:

```powershell
irm https://raw.githubusercontent.com/ZeusForge/pcloud-rs/main/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.3.0 -InstallDir D:\Tools\pcloud-rs
```

To uninstall, delete the folder and remove it from your user `Path`
environment variable.

**3. Portable .zip.** Download `pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip`
(or `pcloud-rs-<tag>-aarch64-pc-windows-msvc.zip`) together with its
`.sha256` file from the
[latest release](https://github.com/ZeusForge/pcloud-rs/releases/latest).
In PowerShell:

```powershell
# Replace <tag> with the release tag, for example v0.3.0, and use the
# x86_64 or aarch64 archive that matches your PC.
Get-FileHash .\pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Get-Content .\pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip.sha256
Expand-Archive .\pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip -DestinationPath .
.\pcloud-rs-<tag>-x86_64-pc-windows-msvc\pcloud-rs.exe --version
```

The two hashes should match. Put `pcloud-rs.exe` in a folder on your `PATH`
if you want to run it by name.

After installing with the installer or the script, open a new terminal and run
`pcloud-rs login` (see [Log in](#log-in)). On Windows the state directory
defaults to `%USERPROFILE%\.local\state\pcloudcc-rs` when `HOME` is not set,
and the passphrase file defaults to `%USERPROFILE%\.pcloud_crypto_pass`. To
keep the passphrase in Windows Credential Manager instead, see
[Crypto Folder passphrase](#crypto-folder-passphrase).

### Build from source

The crates are not published on crates.io. From a checkout of this
repository:

```sh
cargo build --release
```

This produces two binaries:

- `target/release/pcloud-rs`
- `target/release/pcloud-rs-fuse`

Optionally, install them into `~/.local/bin` (make sure it is on your `PATH`;
the systemd unit expects `pcloud-rs-fuse` there):

```sh
mkdir -p ~/.local/bin
install -m 0755 target/release/pcloud-rs target/release/pcloud-rs-fuse ~/.local/bin/
```

## Usage

`pcloud-rs --help`, `pcloud-rs COMMAND --help` and `pcloud-rs-fuse --help`
list all options.

### Log in

```sh
pcloud-rs login
```

You are asked for your e-mail address (unless you pass `--username`), your
password (hidden) and, if two-factor authentication is enabled, the 2FA code:

```text
$ pcloud-rs login
pCloud Email: you@example.com
Password:
2FA: 123456
```

With `--recovery-code` the last prompt is `Recovery Code: `.

```sh
pcloud-rs login --username you@example.com --trust-device
pcloud-rs login --recovery-code     # use a 2FA recovery code instead
pcloud-rs status                    # account, quota, Crypto set-up, API host
```

All other commands and the daemon use the saved token. To remove the saved
login from this machine, delete the `token` file in the state directory.

### Browse and download

```sh
pcloud-rs ls -l /
pcloud-rs stat /Documents/report.pdf
pcloud-rs hash /Documents/report.pdf                # prints "<sha256>  /Documents/report.pdf"
pcloud-rs get /Documents/report.pdf ./report.pdf
pcloud-rs get /Documents/notes.txt - | less         # to stdout
pcloud-rs --json ls /Documents
```

### Crypto Folder passphrase

The passphrase is needed only to unlock the Crypto Folder, so commands that
don't touch the Crypto Folder never look it up. Choose where it comes from
with `--crypto-pass-source` (for both `pcloud-rs` and `pcloud-rs-fuse`):

| Source | Where the passphrase is | Trade-offs |
|---|---|---|
| `prompt` | Typed at `Crypto Passphrase: ` on the terminal, kept in RAM only | Nothing is stored anywhere. You type it every time (the daemon asks once, at startup), so it cannot start unattended. |
| `keyring` | The OS keyring: Secret Service (GNOME Keyring, KWallet, KeePassXC) on Linux, Windows Credential Manager, macOS Keychain. Service `pcloud-rs`, user `crypto-passphrase` | Encrypted at rest by the keyring and unlocked with your login. While it is unlocked, programs running as you can read it. On Linux it needs a desktop session (D-Bus); headless servers usually have none. |
| `systemd` | A systemd credential, `$CREDENTIALS_DIRECTORY/pcloud_crypto_pass`, sealed with `systemd-creds encrypt --with-key=tpm2` (Linux) | Encrypted on disk, decrypted only by systemd when it starts the service, and bound to this machine's TPM2: the sealed file is useless elsewhere. Starts unattended. Only inside a systemd service with `LoadCredentialEncrypted=`. |
| `file` | A plaintext file: `--crypto-pass-file FILE`, default `~/.pcloud_crypto_pass` | Simplest and works everywhere, but anyone who can read the file, a backup or the disk can decrypt your Crypto Folder (with access to your account). Opt-in: the default file is used only if you create it. |

Prefer `prompt`, `keyring` or a TPM2-sealed `systemd` credential; use a
plaintext file only when none of them fits.

**`auto` (the default).** An explicitly given `--crypto-pass-file` is used.
Otherwise the first of these that is available is used:

1. `systemd`: `$CREDENTIALS_DIRECTORY/pcloud_crypto_pass` exists (only inside
   a systemd service);
2. `keyring`: the OS keyring has an entry (a keyring that cannot be reached,
   for example without a D-Bus session, is skipped);
3. `file`: `~/.pcloud_crypto_pass` exists;
4. `prompt`: stdin is a terminal.

If the source that is found holds a wrong passphrase, the unlock fails; `auto`
does not go on to the next source. With an explicit source, only that one is
used, and an error says what is missing and what to use instead. A service
never prompts: with a missing source the daemon keeps the Crypto Folder
locked and logs the reason. `--crypto-pass-file` can only be combined with
`file` or `auto`.

**See what this machine supports.** `pcloud-rs crypto sources` (or
`pcloud-rs --json crypto sources`) lists the sources, their state here, the
one `auto` would use, and TPM2 support for systemd-creds. It never prints a
passphrase. For example:

```text
$ pcloud-rs crypto sources
Crypto Folder passphrase sources (--crypto-pass-source auto):
  prompt   ready        asks "Crypto Passphrase: " when unlocking; kept in RAM only, never stored
  keyring  stored       Secret Service: service "pcloud-rs", user "crypto-passphrase"
                        a passphrase is stored (remove it with `pcloud-rs crypto keyring delete`)
  systemd  missing      $CREDENTIALS_DIRECTORY/pcloud_crypto_pass
                        only set inside a systemd service with LoadCredentialEncrypted=pcloud_crypto_pass; ...
  file     missing      /home/you/.pcloud_crypto_pass
                        plaintext on disk, opt-in: prefer prompt, keyring or systemd

auto order: systemd > keyring > file > prompt
would use:  keyring

TPM2 for systemd-creds: yes
  /dev/tpmrm0    present
  /dev/tpm0      present
  systemd-creds  /usr/bin/systemd-creds
  has-tpm2       yes (systemd-analyze has-tpm2: +firmware +driver +system +subsystem +libraries)
  TPM2 is usable: seal the passphrase with `systemd-creds encrypt --with-key=tpm2`
```

The TPM2 check looks for `/dev/tpmrm0` and `/dev/tpm0` and for
`systemd-creds`, and asks systemd itself with `systemd-analyze has-tpm2`
(systemd 257 and newer) or `systemd-creds has-tpm2` (older). The result is
`yes` (usable), `partial` (some parts are missing, each one explained) or
`no`. On Windows and macOS it reports that systemd-creds TPM2 sealing is
Linux-only and points to the keyring and the prompt.

#### Prompt

```sh
pcloud-rs --crypto-pass-source prompt crypto check   # asks "Crypto Passphrase: "
pcloud-rs ls -l "/Crypto Folder"                     # auto: prompts if nothing else is set up
```

Without a terminal (in scripts, cron or services) the prompt fails with an
error that suggests `--crypto-pass-source keyring`, `--crypto-pass-source
systemd` or `--crypto-pass-file`.

#### OS keyring (Linux, Windows, macOS)

```sh
pcloud-rs crypto keyring set        # Crypto Passphrase: / Confirm Crypto Passphrase:
pcloud-rs crypto keyring status     # stored or not; never prints it
pcloud-rs --crypto-pass-source keyring crypto check
pcloud-rs crypto keyring delete
```

On Linux the entry lives in the Secret Service of your desktop session
(GNOME Keyring, KWallet or KeePassXC), reached over the session D-Bus with a
pure-Rust client. On Windows it is a generic credential in Credential Manager
(`pcloud-rs.exe crypto keyring set` in PowerShell), protected by your Windows
login. A locked keyring may show its unlock dialog; pcloud-rs gives up after
60 seconds. `pcloud-rs-fuse` started as a user service with your desktop
session can use the keyring too.

#### TPM2-sealed systemd credential (Linux)

For `pcloud-rs-fuse` as a systemd user service (systemd 256 or newer for
user-scoped credentials). First check for `TPM2 for systemd-creds: yes` in
`pcloud-rs crypto sources`, then seal the passphrase (it is typed, never
echoed, and never written to disk unencrypted):

```sh
mkdir -p ~/.config/credstore.encrypted
systemd-ask-password -n 'Crypto Passphrase:' | systemd-creds encrypt --user --with-key=tpm2 \
    --name=pcloud_crypto_pass - ~/.config/credstore.encrypted/pcloud_crypto_pass
```

Then uncomment `LoadCredentialEncrypted=pcloud_crypto_pass` in
`~/.config/systemd/user/pcloud-rs.service` and run
`systemctl --user daemon-reload && systemctl --user restart pcloud-rs.service`.
The default `--crypto-pass-source auto` picks the credential up; use
`--crypto-pass-source systemd` to require it. To check the credential without
the daemon:

```sh
systemd-run --user --pty -p LoadCredentialEncrypted=pcloud_crypto_pass \
    ~/.local/bin/pcloud-rs --crypto-pass-source systemd crypto check
```

For a system service (`User=` set to you), seal it as root into
`/etc/credstore.encrypted` and load it from there:

```sh
sudo install -d -m 0700 /etc/credstore.encrypted
sudo sh -c "systemd-ask-password -n 'Crypto Passphrase:' | systemd-creds encrypt --with-key=tpm2 \
    --name=pcloud_crypto_pass - /etc/credstore.encrypted/pcloud_crypto_pass"
# in the unit: LoadCredentialEncrypted=pcloud_crypto_pass:/etc/credstore.encrypted/pcloud_crypto_pass
```

`--with-key=host+tpm2` additionally binds the credential to this
installation. Without a usable TPM2, `--with-key=host` still keeps the
passphrase out of plaintext files, but its key is a file on the same disk.
An explicit `--crypto-pass-source systemd` outside such a service fails with
an error that explains the TPM2 status and suggests the keyring or the prompt.

#### Plaintext file (opt-in)

For compatibility with earlier versions and for machines where nothing else
works. Create the file yourself; for example, in bash (the passphrase stays
out of your shell history and the process list):

```sh
( umask 077 && IFS= read -rsp 'Crypto Passphrase: ' p && echo && printf '%s\n' "$p" > ~/.pcloud_crypto_pass )
chmod 600 ~/.pcloud_crypto_pass
```

The file holds the passphrase as is; one trailing newline (`\n` or `\r\n`) is
removed. It must not be empty, contain NUL bytes or be larger than
4096 bytes, and pcloud-rs warns if other users can access it or if it belongs
to someone else. `auto` uses `~/.pcloud_crypto_pass` when it exists; another
file is used with `--crypto-pass-file FILE`.

#### Check the Crypto Folder

```sh
pcloud-rs crypto status             # is Crypto set up for this account?
pcloud-rs crypto check              # unlock, verify the key pair, lock again; shows the source used
pcloud-rs ls -l "/Crypto Folder"    # decrypted names
pcloud-rs --crypto-pass-file /path/to/passphrase-file ls "/Crypto Folder"
```

### Upload, move and delete

```sh
pcloud-rs mkdir -p "/Crypto Folder/Projects/2026"
pcloud-rs put ./report.pdf "/Crypto Folder/Projects/2026/"    # encrypted upload
pcloud-rs put --force ./report.pdf /Documents/report.pdf       # replace an existing file
pcloud-rs mv /Documents/draft.txt /Documents/final.txt         # rename
pcloud-rs mv /Documents/final.txt /Archive/                    # move into a folder
pcloud-rs rm --allow-delete --yes /Archive/old.txt
pcloud-rs rmdir --allow-delete --yes /Archive/empty-folder
```

`mv` refuses to move between the Crypto Folder and the rest of the drive. To
do that, download the file with `get`, upload it with `put`, and then delete
the original.

### Batch moves and verification

```sh
printf '%s\t%s\n' /Inbox/a.jpg /Photos/2026/a.jpg /Inbox/b.jpg /Photos/2026/b.jpg > /path/to/plan.tsv
pcloud-rs batch-mv /path/to/plan.tsv            # dry run: shows what would be moved
pcloud-rs batch-mv --apply /path/to/plan.tsv    # moves, journaled to /path/to/plan.tsv.journal.jsonl
```

If an applied run stops at a failure, fix the cause and run the same command
again: completed entries are skipped.

```sh
( cd /path/to/local/photos && sha256sum *.jpg ) > /path/to/photos.sha256
pcloud-rs verify --base /Photos/2026 /path/to/photos.sha256
```

To hash many remote files, give `hash` a list. One process then does all of
them, and the output is a manifest for `verify`:

```sh
printf '%s\n' /Photos/2026/a.jpg /Photos/2026/b.jpg > /path/to/list.txt
pcloud-rs hash --batch /path/to/list.txt > /path/to/remote.sha256
pcloud-rs --json hash --batch - < /path/to/list.txt    # one JSON object per line
```

### Mount with pcloud-rs-fuse

```sh
mkdir -p ~/pCloudDrive
pcloud-rs-fuse      # mounts ~/pCloudDrive and runs in the foreground; Ctrl-C unmounts
```

Run in a terminal without another passphrase source, it asks
`Crypto Passphrase: ` once at startup.

More examples:

```sh
pcloud-rs-fuse --read-only ~/pCloudDrive
pcloud-rs-fuse --no-crypto --cache-mb 256 ~/pCloudDrive
pcloud-rs-fuse --crypto-pass-source prompt ~/pCloudDrive
pcloud-rs-fuse --crypto-pass-source keyring ~/pCloudDrive
pcloud-rs-fuse -v --crypto-pass-file /path/to/passphrase-file ~/pCloudDrive
```

To unmount from another terminal (the daemon then exits with code 0):

```sh
fusermount3 -u ~/pCloudDrive
```

If the daemon is killed without unmounting (for example with SIGKILL), the
mount point can be left behind as a dead mount ("Transport endpoint is not
connected"), and `pcloud-rs-fuse` refuses to start on it. Clean it up with
`fusermount3 -u ~/pCloudDrive` (add `-z` for a lazy unmount if it is busy).

### Run as a systemd user service

[`crates/pcloud-fuse/dist/pcloud-rs.service`](crates/pcloud-fuse/dist/pcloud-rs.service)
is a template for a systemd **user** unit; nothing installs or enables it
automatically. As shipped, it:

- runs `%h/.local/bin/pcloud-rs-fuse --crypto-pass-source auto %h/pCloudDrive`
  (systemd expands `%h` to your home directory), so the passphrase comes from
  a systemd credential, the OS keyring or `~/.pcloud_crypto_pass`, in that
  order (a service never prompts);
- has a commented-out `LoadCredentialEncrypted=pcloud_crypto_pass` line for a
  TPM2-sealed passphrase, with the setup commands in its comments (see
  [TPM2-sealed systemd credential](#tpm2-sealed-systemd-credential-linux));
- skips starting while a `pcloudcc.service` user unit is active, so that only
  one client owns the mount point (a skipped start is not a failure);
- detaches a dead mount left by a crash with `fusermount3 -uz`, before it
  starts and after it stops;
- restarts on failure after 5 seconds, and allows 60 seconds to start and
  30 seconds to stop;
- sets `LimitCORE=0`, so no core dumps are written;
- appends its output to `%h/.local/state/pcloud-rs-fuse.log`;
- starts with your user session (`WantedBy=default.target`).

Install it after logging in with `pcloud-rs login` (and, if you use the Crypto
Folder, setting up a passphrase source: `pcloud-rs crypto keyring set`, a
systemd credential, or a passphrase file):

```sh
mkdir -p ~/.local/bin ~/.config/systemd/user ~/pCloudDrive
install -m 0755 target/release/pcloud-rs-fuse ~/.local/bin/
install -m 0644 crates/pcloud-fuse/dist/pcloud-rs.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now pcloud-rs.service
```

Check on it, and stop and disable it:

```sh
systemctl --user status pcloud-rs.service
tail -f ~/.local/state/pcloud-rs-fuse.log
systemctl --user disable --now pcloud-rs.service
```

Edit the paths in `ExecStart`, `ExecStartPre` and `ExecStopPost` if your
mount point or binary are elsewhere. Add `--state-dir` to `ExecStart` if you
use a non-default state directory, `--crypto-pass-file FILE` for a passphrase
file elsewhere, or `--no-crypto` if you don't use the Crypto Folder. Without a
passphrase source the drive is still mounted, with the Crypto Folder locked
(the log says why).

### Replacing pcloudcc

- pcloud-rs has its own login and state and does not read `pcloudcc`'s data,
  so log in once with `pcloud-rs login`.
- Only one client may own the mount point, and `pcloud-rs-fuse` refuses to
  mount over a live mount such as the one `pcloudcc` makes. Stop the old
  client first; if it runs as a user unit named `pcloudcc.service`, use
  `systemctl --user disable --now pcloudcc.service`.
- To try pcloud-rs alongside the old client first, mount it read-only on
  another directory:
  `mkdir -p ~/pcloud-test && pcloud-rs-fuse --read-only ~/pcloud-test`.

### Defaults and files

| What | Default | Override |
|---|---|---|
| State directory | `$XDG_STATE_HOME/pcloudcc-rs`, or `~/.local/state/pcloudcc-rs` if `XDG_STATE_HOME` is unset or empty | `--state-dir DIR` |
| Saved login token | `STATE_DIR/token` | |
| Device id (random, created on first use) | `STATE_DIR/deviceid` | |
| API host (learned at login) | `STATE_DIR/apiserver`, otherwise `binapi.pcloud.com` | `--host HOST` |
| Write spool of the daemon | `STATE_DIR/spool/` (mode 0700) | `--state-dir DIR` |
| Shared cap on new connections | `STATE_DIR/connect.slot` (mode 0600; holds one timestamp, no account data) | `--connect-rate 0` switches the cap off |
| Network timeouts, retries and rates | see [Network behaviour](#network-behaviour) | options or `PCLOUD_RS_*` variables |
| Crypto Folder passphrase source | `auto`: systemd credential, then OS keyring, then passphrase file, then prompt | `--crypto-pass-source SOURCE` |
| Crypto Folder passphrase file | `$HOME/.pcloud_crypto_pass` (used only if it exists) | `--crypto-pass-file FILE` |
| OS keyring entry | service `pcloud-rs`, user `crypto-passphrase` | |
| systemd credential | `$CREDENTIALS_DIRECTORY/pcloud_crypto_pass` | `LoadCredentialEncrypted=` in the unit |
| Mount point | `$HOME/pCloudDrive` | `pcloud-rs-fuse MOUNTPOINT` |
| `batch-mv` journal | `PLAN.journal.jsonl` | `--journal PATH` |
| Log of the systemd unit | `~/.local/state/pcloud-rs-fuse.log` | edit the unit |

### Exit codes

`pcloud-rs`:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Any other error (network, TLS, authentication, invalid argument, local I/O) |
| 2 | Usage error, for example `--crypto-pass-file` with a `--crypto-pass-source` other than `file` or `auto`, or `rm`/`rmdir` without both `--allow-delete` and `--yes` (checked before anything else is done) |
| 3 | Not logged in |
| 4 | Remote path not found |
| 5 | Crypto Folder error, for example a wrong passphrase, no usable passphrase source (an unreadable file, no keyring entry, no terminal for the prompt, no systemd credential), an unreachable OS keyring or a failed integrity check |
| 6 | Refused by a safety rule |
| 7 | The destination already exists |
| 8 | Some items failed (`verify` mismatches or errors, `hash --batch` errors, `batch-mv` failures) |

`pcloud-rs-fuse` exits with 0 after a clean unmount, 2 for an unusable mount
point or an invalid option, 3 if there is no saved login or pCloud rejected it
(run `pcloud-rs login`), and 1 for any other failure.

## Tests

```sh
cargo test --workspace
```

The test suite runs offline against an in-process fake pCloud server, so it
needs no account, no network and no FUSE. It covers the binapi protocol,
login and 2FA, Crypto Folder key handling and the encrypted file format,
uploads, moves and deletes with their safety checks, the batch journal and
resuming, the daemon's file system logic and read cache, the CLI's argument
handling, the passphrase sources and the TPM2 check, and checks that trace
logs never contain secrets. The passphrase tests use an in-memory keyring, a
scripted prompt and a fake machine for the TPM2 check; the CLI tests that
reach the keyring code run with a temporary `HOME` and a D-Bus address that
does not exist, so no test ever reads or writes your real OS keyring or
passphrase file.

The network behaviour is tested in `crates/pcloud-core/tests/resilience.rs`
against mock servers on the loopback interface: a port that refuses
connections, and a TLS server that can stay silent, send its handshake one
byte at a time, reset or close the connection, or answer normally. The TLS
server uses a throwaway certificate authority that exists only in that test
file and is trusted only by the test's own connector. No test connects to
pCloud.

**Kernel-level FUSE test (opt-in).** `crates/pcloud-fuse/tests/mount.rs`
mounts the file system, backed by the fake server, on a temporary directory
and uses it through ordinary system calls. It then checks that SIGTERM (also
while another process is writing a file) and an external unmount all end
cleanly, without leaving a stale mount. It never touches `~/pCloudDrive` or a
real account. Because it needs `/dev/fuse` and `/usr/bin/fusermount3`, it is
ignored by default:

```sh
cargo test -p pcloud-fuse --test mount -- --ignored
```

**C known-answer vectors.** `crates/pcloud-core/tests/cvectors.rs` checks the
codecs, the name and sector ciphers, the encrypted file layout, PBKDF2 and the
private key decryption against vectors produced by pCloud's original C code.
The vectors are checked in as `crates/pcloud-core/tests/data/cvectors.txt`,
so running the tests needs nothing else. Regenerating them needs a checkout of
the pCloud console-client C sources, a C compiler and the OpenSSL development
headers:

```sh
REF=/path/to/console-client/pCloudCC/lib/pclsync tools/cvectors/build.sh
```

The script copies fixed line ranges out of `pcrypto.h`, `pcrypto.c`,
`pfscrypto.c` and `plibs.c` (the reference tree is only read), compiles them
together with a small harness against OpenSSL's libcrypto in
`tools/cvectors/gen/`, and writes `tools/cvectors/vectors.txt`. The line
ranges match the revision the script was written against, so other revisions
may need adjustments. To test against new vectors, copy them over
`crates/pcloud-core/tests/data/cvectors.txt`.

## Security notes

- Together with access to your pCloud account, the passphrase is all it
  takes to decrypt your Crypto Folder. Prefer the prompt, the OS keyring or a
  TPM2-sealed systemd credential to a plaintext passphrase file (see the
  trade-offs in [Crypto Folder passphrase](#crypto-folder-passphrase)). If you
  do use a file, keep it private (`chmod 600`, owned by you), ideally on an
  encrypted disk. If you don't use the Crypto Folder, set up no source, or
  mount with `--no-crypto`.
- The passphrase is read from its source only when the Crypto Folder is
  unlocked, kept in zeroized memory, and never logged or printed;
  `crypto sources` and `crypto keyring status` only say whether it is there.
  On Linux it travels to and from the Secret Service over your private
  session D-Bus without the Secret Service's optional extra session
  encryption.
- Crypto Folder data cannot be recovered without the passphrase, so keep a
  safe copy of it as well.
- The `token` file in the state directory grants access to your pCloud
  account. Protect it like a password; delete it to remove the login from a
  machine.
- The password is sent to pCloud over TLS, with the server certificate checked
  against the system trust store, as pCloud's own clients do. It is never
  stored. pcloud-rs has no option to take the password or 2FA codes from
  arguments, environment variables or scripts.
- Files over 8 MiB that are being written through the mount are buffered
  unencrypted on local disk, in unnamed temporary files under the state
  directory, until they are uploaded. Use full-disk encryption if that
  matters to you.
- Debug logs (`-vv`) never contain passwords, tokens, keys, passphrases or
  file contents, but they can contain file names, paths and ids.
- Plain (unencrypted) files read through the mount are protected in transit by
  TLS; whole-file downloads with `get`, `hash` and `verify` are also checked
  against pCloud's checksum. Crypto Folder files are always authenticated.

## Disclaimer

pcloud-rs is an unofficial community project. It is not affiliated with,
endorsed by or supported by pCloud AG. pCloud and Crypto Folder are
trademarks of their owner and are used here only to describe what this
software works with.

The software is provided "as is", without warranty of any kind (see
[LICENSE](LICENSE)). Use it at your own risk, and keep independent backups of
your important data.

## License

MIT, see [LICENSE](LICENSE).
