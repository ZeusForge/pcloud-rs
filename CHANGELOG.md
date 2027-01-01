# Changelog

All notable changes to pcloud-rs are listed here, newest first.

## 0.3.1 (2026-12-31)

This release makes both programs cope with the ways in which pCloud's API
servers turn connections away. Existing options, output formats and exit
codes work as before.

### What a full-speed test showed

On 2026-12-31 a test ran many `pcloud-rs` commands in parallel against
pCloud, each with its own connection, on top of a running FUSE mount.

1. **New connections are refused when they arrive too quickly.** Above
   roughly 30 to 50 new connections per second the API front end answered
   with `Connection refused`. 4 and 8 commands in parallel (13 to 14 new
   connections per second) ran clean, 16 (27 per second) had one burst of 9
   failures, and 32 (about 55 per second) were refused after about 5 seconds.
2. **Some connections are accepted and never answered.** About one call in
   3,000 got a TCP connection whose TLS handshake was never answered. The
   first TLS packet was re-sent for 150 seconds without a reply, and the
   call hung for more than 3 minutes. The next attempt succeeded every time.
3. **TLS handshakes are reset under load.** With about 110 connections open
   at once, two handshakes ended with `Connection reset by peer`.
4. **Starting a process costs more than the work for a small file.** Each
   command spends about 0.13 CPU seconds on start-up (TLS handshake, login
   state, unlocking the Crypto Folder).
5. **Big folders are slow through the mount, and the daemon's memory grows.**
   See [Not in this release](#not-in-this-release).

Up to 0.3.0 a refused or reset connection failed a read-only call after two
quick retries and a change (upload, move, delete) at once, and there was no
limit on the TLS handshake other than the 180 second read timeout.

### Added

- **Connect timeout.** One connection attempt, TCP connect plus TLS
  handshake, has 20 seconds in total. After that it is dropped and a new
  connection is tried. A server that sends its handshake very slowly cannot
  stretch the limit.
- **Retries with exponential backoff and jitter.** A connection that is
  refused, reset, closed or not answered while connecting is tried again, up
  to 5 times. The pauses are 0.5, 1, 2, 4 and 8 seconds, each shortened at
  random by up to half. This applies to every call, changes included,
  because a connection that never came up has sent nothing.
- **A cap on new connections per second**, 10 by default and evenly spaced.
  It is shared by all `pcloud-rs` and `pcloud-rs-fuse` processes that use the
  same state directory, through the file `STATE_DIR/connect.slot`. The file
  holds one timestamp and no account data, and is never written through a
  symbolic link. If it cannot be used, the cap still applies within each
  process.
- **Options and environment variables** on both programs. The option wins
  over the variable, and `-vv` logs the values in effect (`network
  settings`).

  | Option | Environment variable | Default | Meaning |
  |---|---|---|---|
  | `--connect-timeout SECS` | `PCLOUD_RS_CONNECT_TIMEOUT` | `20` | Seconds for one connection attempt. `0` = no limit. |
  | `--read-timeout SECS` | `PCLOUD_RS_READ_TIMEOUT` | `60` | Seconds to wait for data before a connection counts as dead. `0` = no limit. |
  | `--retries N` | `PCLOUD_RS_RETRIES` | `5` | How many times a failed attempt is repeated. `0` = never. |
  | `--connect-rate N` | `PCLOUD_RS_CONNECT_RATE` | `10` | New connections per second. `0` = unlimited. |
  | `--rate-limit N` (existing) | `PCLOUD_RS_RATE_LIMIT` (new) | `20` (`pcloud-rs`), `50` (`pcloud-rs-fuse`) | API requests per second. `0` = unlimited. |

- **`pcloud-rs hash --batch LIST`** hashes every file named in `LIST` (one
  remote path per line, `-` for stdin) in one process, up to `--concurrency`
  (1 to 4, default 4) at a time over kept-open connections. Results are
  printed as they are ready, as `sha256sum` lines or with `--json` as one
  JSON object per line, so the command can also run as a long-lived helper
  that is fed paths through a pipe. This answers finding 4 for `hash`.
- **`pcloud-rs-fuse --cache-ttl SECS`** (`PCLOUD_RS_CACHE_TTL`, default `5`,
  0 to 3600) sets how long listings and attributes are cached. The default
  is unchanged. A longer time helps with finding 5: a walk over a big folder
  then needs one listing, where it used to need a request per entry once the
  5 seconds were over.
- **Messages that say what failed**, for example
  `cannot connect to binapi.pcloud.com: Connection refused (os error 111) (gave up after 6 attempts)`,
  `TLS handshake with binapi.pcloud.com timed out: not completed within 20 s`
  and `no data from binapi.pcloud.com for 60 s (read timeout)`.
- **Tests with mock servers.** `crates/pcloud-core/tests/resilience.rs` runs
  the new behaviour against a refusing port and a scripted TLS server on the
  loopback interface. No test connects to pCloud.

### Changed

- **The read timeout is 60 seconds (was 180).** It limits each wait for data
  and never the length of a transfer, so a large download that keeps
  delivering data is not cut off. The reply to a change still gets at least
  180 seconds, because a change that timed out cannot safely be repeated.
- **Read-only calls are retried up to 5 times with backoff** (were 2 quick
  retries, 0.25 and 0.5 seconds apart).
- **A change is still sent only once.** It is retried while connecting, and
  never after the request may have reached pCloud. As before, the one
  exception is a kept-open connection that turns out to be dead before any
  part of the reply arrived.
- **A dead kept-open connection is replaced at once**, without using up a
  retry. The most recently used connection is reused first, and the mount
  keeps up to 8 idle connections (was 4).
- **The first retry of a call is logged as a warning**, so a slow command
  explains itself. `-vv` shows every retry and every wait for a connection
  slot.
- **A certificate that is not accepted is never retried.** Every handshake is
  verified in full, and retrying does not weaken any check.
- **Failing takes longer when there is no network.** With the default 5
  retries a call gives up after 8 to 15 seconds of pauses. Use `--retries 0`
  to fail at once.
- **Error texts for connection failures are new.** A refused connection used
  to read `i/o error: Connection refused (os error 111)`. Exit codes are
  unchanged.
- **Rust 1.89 or newer is needed to build** (was 1.88), for file locking in
  the standard library.

### Defaults and why

| Setting | Default | Reason |
|---|---|---|
| Connect timeout | 20 s | A healthy connection is up in well under a second. The unanswered handshakes in the test got no reply in 150 seconds, so waiting longer does not help, and the next attempt worked every time. |
| Read timeout | 60 s | Long enough for a slow reply to a listing or a block of data, short enough that a dead connection does not hold a call for 3 minutes. |
| Retries | 5 | With the pauses above that is 8 to 15 seconds of waiting. The bursts of refusals in the test lasted 1 to 2 seconds. |
| New connections | 10 per second | Below the 13 to 14 per second that ran clean in the test, and well under the 27 per second that saw the first refusals. Many commands in parallel now get going at 10 per second in total; `--connect-rate 13` gives the speed of the test. |
| Request rate | unchanged | The test found a limit on new connections and none on requests. |

### Version

The version is 0.3.1. The command-line interface only grew: the new options
are additive and the exit codes are the same. Two defaults did change (the
read timeout and the number of retries), and error texts for connection
failures are worded differently. That did not call for 0.4.0.

### Not in this release

These findings from the same test are still open:

- A batch mode for `ls`. `hash --batch` is in this release; listing many
  folders still takes one command, and one walk from the root, per folder.
- Big folders through the mount: every entry needs its own `stat` once the
  cache has expired. `--cache-ttl` works around it; serving `stat` from the
  listing, or READDIRPLUS, would fix it.
- The daemon's memory grows by about 1 KB per file or folder it is asked
  about and is never released. The inode table needs a limit or an expiry.

## 0.3.0 (2026-12-25)

- Windows installer (Inno Setup, per user, no administrator rights needed)
  for x64 and ARM64.
- `install.ps1`, a PowerShell one-liner that downloads the right archive,
  checks its SHA-256 and adds `pcloud-rs` to the user `PATH`.
- The release workflow builds, tests and publishes both installers.

## 0.2.0 (2026-12-25)

- `--crypto-pass-source auto|prompt|keyring|systemd|file` on both programs.
- The Crypto Folder passphrase can be kept in the OS keyring
  (`pcloud-rs crypto keyring set|status|delete`) or sealed with a TPM2 as a
  systemd credential.
- `pcloud-rs crypto sources` shows which sources this machine supports.
- Shorter prompts for login, 2FA and the passphrase.

## 0.1.0 (2026-12-24)

- First release: the command-line client `pcloud-rs` for Linux and Windows,
  and the FUSE daemon `pcloud-rs-fuse` for Linux, both with client-side
  Crypto Folder support.
- Prebuilt archives for Linux and Windows (x86_64 and ARM64) with SHA-256
  checksums.
