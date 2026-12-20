# Windows support: what actually blocks it today

Research for #3. Written against `main` @ `11d87ca`.

**Method and honesty.** Everything below was read from the source in this repository. No Windows build was produced and nothing was run on Windows, so nothing here is a claim about runtime behaviour on Windows; the claims are about what the code does today and what would follow from it. Where a conclusion depends on a Windows API detail (sharing violations, `FSP_FSCTL_VOLUME_PARAMS` flags), it is marked as a check to run in M0/M1, not as a result.

The goal is narrow: identify the concrete places where the current implementation meets a Windows wall, give the alternatives for each, say what the cheap option costs, and order the work so the first milestones are testable on Linux CI.

## 1. It is not one layer

Most of the Windows discussion in this repository's issues treats it as a mount-backend swap. Reading the code, there are four independent layers, and three of them break before the mount backend is reached.

| Layer | Where | State on Windows |
| --- | --- | --- |
| CLI entry point | `src/main.rs` | `mod run` is `#[cfg(target_os = "linux")]`; the Windows arm prints "not yet ready for this platform" and returns. The binary builds and exits. |
| Mount backend | `src/mount.rs` | `linux` → `linux.rs`; everything else → `dummy.rs`, whose `mount()` returns `FsError::Other("Dummy implementation")`. |
| Unmount path | `src/mount.rs:100` | `umount()` runs the `umount` binary (plain, then `-f`, then `-l`). Called from the cleanup and signal paths in `src/run.rs`. There is no such binary on Windows. |
| On-disk format | `src/crypto.rs:237` | Encrypted names are stored with `/` replaced by `|`. `|` is not a legal character in a Win32 filename. |

Consequence for planning: a `windows.rs` mount backend that forwards to `EncryptedFs` — the shape proposed in the parallel research PRs — would not be reachable, because `main.rs` never calls it, and would fail on any data directory that contains a file whose encrypted name needed the `/` substitution.

## 2. Friction points

### F1. The on-disk name encoding uses a character Windows rejects

`crypto::encrypt_file_name` encrypts the name and then does `encrypted.replace('/', "|")` (`src/crypto.rs:237`); `decrypt_file_name` reverses it with `replace('|', "/")` (`src/crypto.rs:219`). Directory entries are written under `contents/<ino>/ls/<encrypted-name>`.

On Windows, `|` is invalid in a filename at the Win32 layer. Two separate failures follow:

- A data directory created on Linux that contains any such name cannot be opened on Windows: opening the path fails with an invalid-name error, and directory enumeration over that entry fails too.
- New files cannot be created on Windows whenever their encrypted name would contain `/`, which is common in base64 output.

Alternatives:

1. **Translate at the OS boundary only.** Keep the stored format, map `|` to a legal character whenever a path is built. Cost: every path construction in `EncryptedFs` goes through a translation layer, and the same data directory has different on-disk names on different platforms. That defeats the point of a portable encrypted directory and will leak into backups, tests and any tool that touches `data_dir` directly.
2. **Change the alphabet (recommended).** The name is base64; base64url (`-` and `_` instead of `+` and `/`) is legal on NTFS, on ext4 and on APFS. `+` and `=` are legal everywhere too, so only `/` actually needs replacing. Cost: this changes the on-disk format, so old directories need a migration or a dual-read.
3. **Percent- or hex-encode only the illegal characters.** Same migration cost as (2) plus an ambiguity to reason about when decoding.

What the cheap option costs: option (1) looks like it works and quietly makes the format platform-dependent. A user who copies `data_dir` between machines, or who restores a backup made on Linux onto Windows, gets a directory that half-opens. Option (2) is a small, contained format change, and it is the one that makes the rest of the Windows work possible.

Whatever is chosen, the format needs a version marker in `data_dir` and a dual-read path, because the same code runs on Linux and Windows and old directories must keep working.

### F2. Case sensitivity

WinFsp performs case-insensitive name lookup by default unless the volume is configured otherwise (`CaseSensitiveSearch`, `CasePreservedNames` in the volume parameters). Encrypted names are base64, where case is significant: `a` and `A` are different ciphertext characters, and two distinct plaintext names can produce stored names that differ only in case.

Cheap option: leave the defaults. Cost: a lookup for one name can return the entry of another name that differs only in case. That is not a cosmetic problem; the filesystem would serve the wrong file's contents. This has to be configured explicitly and tested on Windows in M1.

### F3. Ownership and permissions collapse to uid 0

`src/lib.rs` defines `UID`/`GID` as `libc::getuid()`/`getgid()` on Linux and macOS and as `0` everywhere else. `EncryptedFs::ensure_root_exists` (`src/encryptedfs.rs:2312`) gates the same call behind `cfg(any(linux, macos))`, so on Windows the root inode is created with `uid: 0, gid: 0`.

Meanwhile the Linux mount layer enforces access with `check_access(attr.uid, attr.gid, attr.perm, req.uid, req.gid, …)` in `open`, `create`, `unlink`, `rename` and friends. On Windows there is no `req.uid`: WinFsp passes a security context, and the file attributes carry no POSIX owner.

Alternatives:

1. **Single-user model for M1.** Treat the mounting process's user as the owner of everything, keep `uid`/`gid` in the metadata untouched, and enforce only the read-only bit. Cheapest, and honest for a first milestone.
2. **Synthesize a security descriptor from the permission bits** and map it back on `setattr`. Expensive, and lossy: NTFS ACLs have no group/world model that matches `0o755` in a way a user would recognise.
3. **Keep the metadata but never enforce it on Windows.** Middle ground; the bits stay meaningful if the directory is later opened on Linux.

What the cheap option costs if it is taken without thinking: files created on Windows are stamped `uid 0`, so when that same `data_dir` is later opened on Linux, every such file appears owned by root, and `check_access` will deny the real user access to their own files. That is a silent cross-platform regression introduced by the Windows port, and it is worth deciding deliberately rather than discovering it.

Note also that `allow_root` and `allow_other` are FUSE mount options. On Windows they have no direct equivalent and should either be rejected at argument parsing or documented as ignored, not silently accepted.

### F4. Name and path length

The stored name is base64 of the ciphertext, so it is roughly 4/3 of the plaintext plus the AEAD tag and nonce. The on-disk path is `data_dir/contents/<ino>/ls/<name>`. Windows has a 260-character default `MAX_PATH` (long paths require opt-in) and a 255 UTF-16-unit limit per component; since the names are ASCII, units equal bytes there.

The limit was known and never enforced: `src/mount/linux.rs:54` has `MAX_NAME_LENGTH` commented out, and the check at `:279` is commented out with it.

Alternatives: enforce the limit at the boundary and return the platform's "name too long" error; or shorten the encoding; or enable long-path support in the binary manifest (which only helps the total path, not the component limit).

What the cheap option costs: without enforcement, `create` succeeds on Linux for names that cannot be represented on Windows. The directory is then unenumerable on Windows, and the failure surfaces far from its cause.

### F5. Atomic metadata writes and open handles

Inode and directory-entry metadata are rewritten through `fs_util::open_atomic_write`, which is `atomic_write_file` with `preserve_mode`/`preserve_owner` applied only under `cfg(unix)` (`src/fs_util.rs`). The writes happen on every attribute change and every directory-entry update (`src/encryptedfs.rs:1342`, `:1891`).

On Windows, replacing a file that another handle has open fails with a sharing violation. Antivirus and the search indexer open files routinely, so a replace-based write can fail intermittently under normal use.

Alternatives: retry the replace with backoff (smallest change, and the failure is transient by nature); or serialize per inode with the locks already used for the hash directory; or move the metadata path onto the `okaywal` dependency that is declared in `Cargo.toml` but not used anywhere in `src/`.

What the cheap option costs: without a retry, a metadata update can return `EIO` on Windows and leave the inode file and its hash-directory entry out of step — which is exactly the state the filesystem is least able to recover from.

### F6. The FUSE-shaped parts of the mount layer

`src/mount/linux.rs` is not a thin adapter; several of its decisions are POSIX decisions:

- `open` translates `libc` open flags (`O_ACCMODE`, `O_TRUNC`, `O_WRONLY`, …) at `:876`. WinFsp supplies `DesiredAccess`, `CreateOptions` and a sharing mode. This is a rewrite, not a translation table.
- `FMODE_EXEC` (`:52`) has no Windows analogue; executability there is decided by extension.
- Windows locking is mandatory and deletion is deferred while handles are open, where FUSE is advisory. The `opened_files_for_write` bookkeeping assumes the POSIX behaviour.
- `FileType` has only `Directory` and `RegularFile` (`src/encryptedfs.rs:98`). Fine for a first milestone, but reparse points must be refused with the right status rather than reported as regular files.
- The `STATFS` constant (`:46`) is a FUSE reply; WinFsp fills its own volume information.
- FUSE has `release`; WinFsp has `Cleanup` (per handle) and `Close` (last handle). Where the code flushes encrypted writes on release today, on Windows that flush has to happen at `Cleanup`, or the data is written after the file is already considered closed.

### F7. Lifecycle: signals and stale mounts

`src/run.rs` installs a `ctrlc` handler and calls `mount::umount` from the cleanup paths. On Windows, a console close or a logoff can terminate the process without running any handler. The drive letter or mount directory then stays claimed, and the next mount fails.

Alternatives: handle `SetConsoleCtrlHandler` events explicitly and check for a stale mount at startup; WinFsp's persistent (mount-manager) mounting is the wrong answer here, since it would survive a reboot.

### F8. Keyring

`keyring` 2.3.2 resolves to Credential Manager on Windows. The CLI's password caching and its feature flags may need a Windows-specific configuration. Low risk, but it belongs in the M1 smoke test rather than in an assumption.

## 3. What the parallel PRs already cover, and what this adds

The open research PRs on this issue converge on: WinFsp as the backend, the license checkpoint (WinFsp's GPLv3 with a FLOSS exception against this crate's `MIT OR Apache-2.0`), target-gating the Windows-only dependencies, a callback-to-`EncryptedFs` mapping table, and an M0–M3 skeleton. Those points are correct and this document does not restate them beyond the one-line conclusion that WinFsp is the only realistic backend.

What this document adds, and what the others do not appear to cover:

1. The on-disk name encoding (`/` → `|`) is a hard blocker that predates any mount work, with a migration decision attached (F1).
2. `main.rs` and `run.rs` are Linux-only, so the CLI cannot reach a new backend at all, and `umount` shells out to a Linux binary (section 1).
3. `uid`/`gid` collapse to 0 on Windows and the resulting cross-platform permission regression when a directory moves back to Linux (F3).
4. Case-insensitive lookup in WinFsp against case-sensitive base64 names (F2).
5. Replace-based metadata writes against open handles, and the retry that makes them safe (F5).
6. `Cleanup` versus `release` as the flush point (F6).

## 4. Staged plan

**M0 — no Windows machine needed, all of it testable on Linux CI.**
- Add a format version marker to `data_dir` and dual-read the name alphabet; write base64url going forward. Tests: a directory written in the old format still opens; a name containing `/` in its base64 survives a round trip; a directory written in the new format opens on both paths.
- Make the owner abstraction explicit (`platform::owner()` instead of the `lib.rs` statics) so the Windows behaviour is a decision rather than a fallback.
- Enforce the name-length limit at `lookup`/`create`/`rename` with the correct error, and test it.
- Acceptance: Linux CI green, no change to the on-disk format of an existing directory.

**M1 — Windows build and read-only mount.**
- `cargo check --target x86_64-pc-windows-msvc` in CI.
- `src/mount/windows.rs` wired as a third `cfg` arm in `src/mount.rs`; `main.rs` and a `run` path that is not Linux-gated.
- WinFsp host with `lookup`, `getattr` and `readdir` only, over a directory created on Linux that contains names requiring the alphabet change.
- Acceptance: enumeration shows the right names; a case-only lookup returns not-found rather than the wrong entry; a file whose name would exceed the limit returns the name-too-long status.

**M2 — reads and writes.**
- Full read/write through the encrypted IO; flush at `Cleanup`; metadata writes with retry/backoff under a running indexer.
- Acceptance: a 1 GB file round-trips byte-identically; no `EIO` in the log during a full-directory copy with indexing enabled.

**M3 — mutation, permissions, lifecycle.**
- `create`, `unlink`, `rename`, `setattr`; the permission model decided and documented; unmount on console close; stale-mount detection at startup; CI matrix for Linux and Windows.
- Acceptance: the manual QA script in `docs/readme/Testing.md` passes on Windows, with the permission model written down as the intended behaviour.

## 5. Open questions for the maintainer

1. Is a one-way format bump acceptable for the name alphabet, or must old directories keep being written in the old encoding until a later release? This decides whether M0 is a small change or a compatibility layer.
2. For the first Windows milestone, is a single-user model acceptable (the mounting user owns everything, only the read-only bit enforced), with ACL mapping deferred?
3. Should the Windows CLI mount on demand like the Linux binary, or is a background service the intended shape? That changes F7 and the startup stale-mount check.

## 6. What was not verified

No Windows machine was available for this research, and no Windows build was produced. F2, F5, F6 and F7 depend on Windows API behaviour that must be confirmed in M1/M2; they are listed with the check that would confirm or refute them rather than as findings. The code references are the evidence for everything else.
