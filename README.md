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
- No libfuse and no OpenSSL: the FUSE protocol is spoken directly over
  `/dev/fuse` (mounting through `fusermount3`), and TLS is provided by rustls.
- The command-line tool runs on Linux and Windows. The FUSE mount daemon
  `pcloud-rs-fuse` is Linux-only.

> **Unofficial.** pcloud-rs is a community project. It is not affiliated with
> or endorsed by pCloud AG. See the [disclaimer](#disclaimer).

## Contents

- [Workspace](#workspace)
- [Features](#features)
- [Requirements](#requirements)
- [Build and install](#build-and-install)
  - [Download prebuilt binaries](#download-prebuilt-binaries)
- [Usage](#usage)
- [Tests](#tests)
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
  command-line arguments or environment variables. The password prompt is
  hidden; 2FA codes are short-lived and are echoed to avoid typos.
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
| `get REMOTE LOCAL [--force]` | Download a file (`-` writes it to stdout). Refuses to overwrite an existing local file without `--force`, and refuses to write into `~/pCloudDrive` or another pCloud FUSE mount. |
| `crypto status` | Show whether Crypto is set up and subscribed for the account. |
| `crypto check` | Unlock the Crypto Folder with the passphrase file, verify the key pair, and lock it again. |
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
| `--crypto-pass-file FILE` | Crypto Folder passphrase file (default `$HOME/.pcloud_crypto_pass`), read only when unlocking. |
| `--rate-limit N` | Maximum API requests per second (default 20, `0` = unlimited). |
| `--host HOST` | Use this binapi host instead of the saved or default one. |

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
| `--no-crypto` | off | Leave the Crypto Folder locked: the passphrase file is not read, and everything inside the Crypto Folder returns `EACCES`. |
| `--cache-mb MIB` | `64` | Size of the in-memory read cache; `0` disables the cache and readahead. |
| `--crypto-pass-file FILE` | `$HOME/.pcloud_crypto_pass` | Crypto Folder passphrase file, read when unlocking. |
| `--state-dir DIR` | as for `pcloud-rs` | State directory with the saved login. |
| `--rate-limit N` | `50` | Maximum API requests per second (`0` = unlimited). |
| `--host HOST` | saved host | Override the binapi host. |
| `-v`, `-vv` | | More logging to stderr. Secrets are never logged. |

How it behaves:

- **Startup.** It refuses a mount point that is missing, is not a directory,
  is already mounted (for example by `pcloudcc`) or is a stale FUSE mount. It
  then loads the saved login (run `pcloud-rs login` first), checks the
  account, unlocks the Crypto Folder unless `--no-crypto` is given, and mounts
  with `nosuid`, `nodev`, `auto_unmount` and the file system name `pCloud.fs`.
  Only the user who mounted the drive can access it.
- **Live view, no local database.** Listings and attributes are cached in
  memory for 5 seconds, so changes made elsewhere show up shortly. File
  contents are fetched on demand.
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
- **Locked Crypto Folder.** If unlocking fails at startup (for example a
  missing passphrase file or a wrong passphrase), the drive is still mounted,
  with the Crypto Folder locked: everything inside it returns `EACCES`. After
  a temporary failure such as a network error, unlocking is retried on access
  at most every 30 seconds; after a permanent one, fix the cause and restart
  the daemon.
- **Stopping.** On a signal the mount is detached at once. The daemon then
  waits up to 20 seconds, but only for files that are still open for writing
  (closing them uploads them); a second signal ends the wait. Changes are
  committed only on close or fsync, never half-written: changes that are not
  committed when the wait ends are lost (and logged as an error), and pCloud
  keeps the last committed version. After a clean unmount, including an
  external `fusermount3 -u`, the exit code is 0.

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
- Rust 1.88 or newer, for example installed with rustup.
- A C compiler such as gcc or clang. It serves as the linker and builds
  `ring`, the cryptography backend of rustls.
- The system's CA certificates (for example the `ca-certificates` package):
  pCloud's TLS certificate is verified against the system trust store.
- For `pcloud-rs-fuse`: FUSE 3, that is `/dev/fuse` and `fusermount3`
  version 3.15 or newer (`fusermount3 -V` shows it; it is usually in a package
  named `fuse3`). The daemon mounts with `auto_unmount` but without
  `allow_other`, which older helpers do not support for users other than root.
  No libfuse development files are needed.

## Build and install

### Download prebuilt binaries

Each [release](https://github.com/ZeusForge/pcloud-rs/releases/latest) has
prebuilt archives, so you do not need Rust to install them:

| Platform | Archive | Contents |
|---|---|---|
| Linux x86\_64 | `pcloud-rs-<tag>-x86_64-unknown-linux-gnu.tar.gz` | `pcloud-rs`, `pcloud-rs-fuse`, `pcloud-rs.service`, `README.md`, `LICENSE` |
| Linux ARM64 | `pcloud-rs-<tag>-aarch64-unknown-linux-gnu.tar.gz` | `pcloud-rs`, `pcloud-rs-fuse`, `pcloud-rs.service`, `README.md`, `LICENSE` |
| Windows x86\_64 | `pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip` | `pcloud-rs.exe`, `README.md`, `LICENSE` |
| Windows ARM64 | `pcloud-rs-<tag>-aarch64-pc-windows-msvc.zip` | `pcloud-rs.exe`, `README.md`, `LICENSE` |

Every archive has a matching `.sha256` file, and `SHA256SUMS.txt` lists the
SHA-256 of every archive in the release. The FUSE mount daemon
`pcloud-rs-fuse` is Linux-only, so the Windows archive contains only the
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

**Windows.** Download `pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip` on x86\_64
PCs, or `pcloud-rs-<tag>-aarch64-pc-windows-msvc.zip` on ARM64 PCs (for example
Snapdragon devices), together with its `.sha256` file from the
[latest release](https://github.com/ZeusForge/pcloud-rs/releases/latest).
In PowerShell:

```powershell
# Replace <tag> with the release tag, for example v0.1.0, and use the
# x86_64 or aarch64 archive that matches your PC.
Get-FileHash .\pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Get-Content .\pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip.sha256
Expand-Archive .\pcloud-rs-<tag>-x86_64-pc-windows-msvc.zip -DestinationPath .
.\pcloud-rs-<tag>-x86_64-pc-windows-msvc\pcloud-rs.exe --version
```

The two hashes should match. Put `pcloud-rs.exe` in a folder on your `PATH`
if you want to run it by name. On Windows the state directory defaults to
`%USERPROFILE%\.local\state\pcloudcc-rs` when `HOME` is not set, and the
passphrase file defaults to `%USERPROFILE%\.pcloud_crypto_pass`.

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

### Unlock and check the Crypto Folder

Put the Crypto Folder passphrase into a file that only you can read. The
default location is `~/.pcloud_crypto_pass`. For example, in bash (the
passphrase stays out of your shell history and the process list):

```sh
( umask 077 && IFS= read -rsp 'Crypto Folder passphrase: ' p && echo && printf '%s\n' "$p" > ~/.pcloud_crypto_pass )
chmod 600 ~/.pcloud_crypto_pass
```

The file holds the passphrase as is; one trailing newline (`\n` or `\r\n`) is
removed. It must not be empty, contain NUL bytes or be larger than
4096 bytes, and pcloud-rs warns if other users can access it or if it belongs
to someone else. The file is read only when the Crypto Folder is unlocked, so
commands that don't touch the Crypto Folder never read it.

```sh
pcloud-rs crypto status             # is Crypto set up for this account?
pcloud-rs crypto check              # unlock, verify the key pair, lock again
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

### Mount with pcloud-rs-fuse

```sh
mkdir -p ~/pCloudDrive
pcloud-rs-fuse      # mounts ~/pCloudDrive and runs in the foreground; Ctrl-C unmounts
```

More examples:

```sh
pcloud-rs-fuse --read-only ~/pCloudDrive
pcloud-rs-fuse --no-crypto --cache-mb 256 ~/pCloudDrive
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

- runs `%h/.local/bin/pcloud-rs-fuse --crypto-pass-file %h/.pcloud_crypto_pass %h/pCloudDrive`
  (systemd expands `%h` to your home directory);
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
Folder, creating the passphrase file):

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
mount point, binary or passphrase file are elsewhere. Add `--state-dir` to
`ExecStart` if you use a non-default state directory, or `--no-crypto` if you
don't use the Crypto Folder. Without a passphrase file the drive is still
mounted, with the Crypto Folder locked.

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
| Crypto Folder passphrase file | `$HOME/.pcloud_crypto_pass` | `--crypto-pass-file FILE` |
| Mount point | `$HOME/pCloudDrive` | `pcloud-rs-fuse MOUNTPOINT` |
| `batch-mv` journal | `PLAN.journal.jsonl` | `--journal PATH` |
| Log of the systemd unit | `~/.local/state/pcloud-rs-fuse.log` | edit the unit |

### Exit codes

`pcloud-rs`:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Any other error (network, TLS, authentication, invalid argument, local I/O) |
| 2 | Usage error, or `rm`/`rmdir` without both `--allow-delete` and `--yes` (checked before anything else is done) |
| 3 | Not logged in |
| 4 | Remote path not found |
| 5 | Crypto Folder error, for example a wrong passphrase, an unreadable passphrase file or a failed integrity check |
| 6 | Refused by a safety rule |
| 7 | The destination already exists |
| 8 | Some items failed (`verify` mismatches or errors, `batch-mv` failures) |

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
handling, and checks that trace logs never contain secrets.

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

- Together with access to your pCloud account, the passphrase file is all it
  takes to decrypt your Crypto Folder. Keep it private (`chmod 600`, owned by
  you), ideally on an encrypted disk. If you don't use the Crypto Folder,
  don't create it, or mount with `--no-crypto`.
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
