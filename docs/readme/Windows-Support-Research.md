# Windows support: what actually blocks it today

Research for #3, read against `main` @ `11d87ca`.

**Method and honesty.** Everything below comes from the source in this repository, cited as `file:line` with the minimal fragment. No Windows build was produced and nothing was run on Windows. Claims that depend on Windows API behaviour are marked as checks for M1/M2, not as findings. The one thing this PR does execute is a unit test for the name-separator invariant, which runs on Linux CI.

## 1. It is not one layer

Windows is treated in this repository's issues as a mount-backend swap. The code has four independent layers, and three break before the backend is reached.

| Layer | Evidence | State on Windows |
| --- | --- | --- |
| CLI entry point | `src/main.rs:5-6` `#[cfg(target_os = "linux")] mod run;`, `src/main.rs:10-13` `#[cfg(any(target_os = "macos", target_os = "windows"))] { eprintln!("he he, not yet ready for this platform…"); return Ok(()); }` | The binary builds and exits. `run` does not exist there. |
| Mount backend | `src/mount.rs:11-22` (`#[cfg(target_os = "linux")] mod linux;` / `#[cfg(not(target_os = "linux"))] mod dummy;`), `src/mount/dummy.rs:49` `Err(FsError::Other("Dummy implementation"))` | Any non-Linux target gets the dummy. |
| Unmount path | `src/mount.rs:100-131` `process::Command::new("umount")` (plain, then `-f`, then `-l`); called from `src/run.rs:66`, `:76`, `:87`, `:318`, `:383` | No `umount` binary on Windows. |
| On-disk format | `src/crypto.rs:251` `encrypted = encrypted.replace('/', "\|");` and `src/crypto.rs:220` `String::from(name).replace('\|', "/")` | `\|` is not a legal Win32 filename character. |

A `windows.rs` backend forwarding to `EncryptedFs` — the shape the parallel PRs propose — would be unreachable (`main.rs`) and would fail on any directory containing a substituted name (`crypto.rs:251`).

## 2. Friction points

### F1. The on-disk name encoding uses a character Windows rejects

Directory entries are written as `contents/<ino>/ls/<encrypted name>` (`src/encryptedfs.rs:45` `LS_DIR = "ls"`, `:2347`, `:2363`, `:2442`). The name stored there is produced by `crypto::encrypt_file_name`, which after encrypting does:

```rust
// src/crypto.rs:249-252
let mut encrypted = encrypt(&secret, cipher, key)?;
encrypted = encrypted.replace('/', "|");
Ok(encrypted)
```

and `decrypt_file_name` reverses it:

```rust
// src/crypto.rs:219-221
let name = String::from(name).replace('|', "/");
decrypt(&name, cipher, key)
```

`|` is invalid in a Win32 filename. Two failures follow: a data directory written on Linux containing any substituted name cannot be opened on Windows, and new names cannot be created there whenever the base64 ciphertext contains `/`.

Alternatives:

1. **Translate at the OS boundary.** Keep the format, map `|` when building paths. Cost: every path construction goes through a translation layer, and the same `data_dir` has different on-disk names per platform — visible to backups, tests and any tool that touches `data_dir`.
2. **Change the alphabet (recommended).** The name is base64; base64url (`-`, `_`) is legal on NTFS, ext4 and APFS, and `+`/`=` are legal everywhere, so only `/` needs replacing. Cost: an on-disk format change, so old directories need a version marker plus a dual-read.
3. **Percent- or hex-encode only the illegal characters.** Same migration cost as (2) plus decoding ambiguity.

What the cheap option costs: option (1) looks like it works and makes the format platform-dependent; a directory restored from a Linux backup onto Windows half-opens. Option (2) is contained, and it unblocks everything else.

### F2. Case sensitivity

WinFsp performs case-insensitive lookup by default unless the volume is configured otherwise (`CaseSensitiveSearch`, `CasePreservedNames`). Encrypted names are base64, where case is significant, so two distinct names can produce stored names differing only in case. Leaving the defaults means a lookup can return another file's entry — the wrong contents, not a cosmetic difference. Check in M1; configure explicitly.

### F3. Ownership and permissions collapse to uid 0

```rust
// src/lib.rs:303-311
pub static UID: LazyLock<u32> = LazyLock::new(|| {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    { return unsafe { libc::getuid() }; }
    0
});
```

`GID` mirrors it (`src/lib.rs:313-321`), and `ensure_root_exists` gates the same call (`src/encryptedfs.rs:2312-2316` `#[cfg(any(target_os = "linux", target_os = "macos"))] unsafe { attr.uid = libc::getuid(); … }`), so the root inode is created with `uid: 0, gid: 0` on Windows. Meanwhile the mount layer enforces access with `check_access(attr.uid, attr.gid, attr.perm, req.uid, req.gid, …)` (`src/mount/linux.rs:1316`, used from `open`, `create`, `unlink`, `rename`), and WinFsp supplies a security context, not a `uid`.

Alternatives: single-user model for M1 (mounting user owns everything, enforce only the read-only bit); synthesize a security descriptor from the permission bits and map back on `setattr` (expensive, lossy); keep the metadata and never enforce it on Windows (middle ground).

What the cheap option costs if taken unthinkingly: files created on Windows are stamped `uid 0`, so opening that `data_dir` later on Linux makes them appear root-owned, and `check_access` denies the real user access to their own files. That is a silent cross-platform regression introduced by the port.

`allow_root` / `allow_other` are FUSE mount options with no direct Windows equivalent; they should be rejected or documented as ignored, not silently accepted.

### F4. Name and path length

The stored name is base64 of the ciphertext (roughly 4/3 of the plaintext plus tag and nonce). The on-disk path is `data_dir/contents/<ino>/ls/<name>`. Windows has a 260-character default `MAX_PATH` and a 255-unit component limit; the names are ASCII, so units equal bytes. The limit was known and never enforced:

```rust
// src/mount/linux.rs:54
// const MAX_NAME_LENGTH: u32 = 255 - ENCRYPT_FILENAME_OVERHEAD_CHARS as u32;
// src/mount/linux.rs:279
// if name.len() > MAX_NAME_LENGTH as usize {
```

Alternatives: enforce at the boundary and return the platform's name-too-long error; shorten the encoding; enable long-path support in the manifest (helps only the total path). What the cheap option costs: `create` succeeds on Linux for names Windows cannot represent, and the directory becomes unenumerable there, far from the cause.

### F5. Atomic metadata writes and open handles

```rust
// src/fs_util.rs:39-45
pub fn open_atomic_write(file: &Path) -> io::Result<AtomicWriteFile> {
    let mut opt = AtomicWriteFile::options();
    opt.read(true);
    #[cfg(unix)]
    opt.preserve_mode(true).preserve_owner(true);
    opt.open(file)
}
```

Inode and directory-entry metadata go through it on every attribute change and every entry update (`src/encryptedfs.rs:1342` `write_inode_to_storage`, `:1891` `fs_util::open_atomic_write(&file_path)`). Replacing a file that another handle has open fails on Windows with a sharing violation, and the indexer and antivirus open files routinely.

Alternatives: retry the replace with backoff (smallest change; the failure is transient); serialize per inode with the locks already used for the hash directory; move the metadata path onto `okaywal`, declared at `Cargo.toml:51` and unused in `src/`. What the cheap option costs: a metadata update returns `EIO` and leaves the inode file and its hash entry out of step — the state the filesystem is least able to recover from.

### F6. The FUSE-shaped parts of the mount layer

- `src/mount/linux.rs:876` `match flags as i32 & libc::O_ACCMODE` (`:1053`, `:1155`): WinFsp supplies `DesiredAccess`, `CreateOptions` and a sharing mode, so `open` is a rewrite, not a translation table.
- `src/mount/linux.rs:52` `const FMODE_EXEC: i32 = 0x20;` has no Windows analogue; executability is decided by extension.
- Windows locking is mandatory and deletion is deferred while handles are open; FUSE is advisory, and `opened_files_for_write` assumes the POSIX behaviour.
- `src/encryptedfs.rs:98` `pub enum FileType` has only `Directory` and `RegularFile`; fine for M1, but reparse points must be refused with the right status, not reported as regular files.
- `src/mount/linux.rs:41` `const STATFS: ReplyStatFs` is a FUSE reply; WinFsp fills its own volume information.
- FUSE has `release`; WinFsp has `Cleanup` (per handle) and `Close` (last handle). Where writes are flushed on release today, on Windows they must flush at `Cleanup`, or data lands after the file is considered closed.

### F7. Lifecycle: signals and stale mounts

`src/run.rs:9` `use ctrlc::set_handler;` with the unmount calls at `:66`, `:76`, `:87`, `:318`, `:383`. On Windows a console close or logoff can terminate the process without running a handler; the mount point then stays claimed and the next mount fails. Handle `SetConsoleCtrlHandler` events explicitly and check for a stale mount at startup. Persistent (mount-manager) mounting is the wrong answer: it would survive a reboot.

### F8. Keyring

`keyring` 2.3.2 (`Cargo.toml:44`) resolves to Credential Manager on Windows. The password caching and feature flags may need a Windows-specific configuration. Low risk; belongs in the M1 smoke test, not in an assumption.

## 3. The other four PRs on this issue

| PR | Files | Covers | Leaves out |
| --- | --- | --- | --- |
| #84 | `src/mount/windows.rs` (+225), `docs/windows-implementation-plan.md` (+111), `src/mount.rs` | A mountpoint-validation skeleton and the WinFsp plan | The on-disk format, the CLI gate, ownership, case sensitivity |
| #85 | `docs/windows-support-research.md` (+158) | WinFsp vs Dokany/ProjFS, licensing, dependency gating, callback mapping, CI plan | Same |
| #86 | `docs/WINDOWS_IMPLEMENTATION_RESEARCH.md` (+243) | The `cfg`-arm plan, 24-entry callback mapping, dependency matrix, license checkpoint, M0–M3 | Same |
| #87 | `docs/windows_support_research.md` (+268) | Backend comparison, license, architecture sketch, operation mapping, metadata decisions | Same |
| **#88 (this)** | `docs/readme/Windows-Support-Research.md`, one test | The four layers (section 1), the name-encoding blocker and its migration (F1), the uid/gid regression (F3), case sensitivity (F2), metadata writes (F5), `Cleanup` vs `release` (F6), and a test that pins the separator invariant | The backend comparison and license analysis, which the others already do |

The axis all four leave out is the same: they start at the mount backend. The blockers that exist before it — the stored name alphabet, the Linux-only entry point, the collapsed ownership — decide whether a backend can work at all, so this document starts there and treats the WinFsp mapping as settled by the others.

## 4. Staged plan

**M0 — no Windows machine needed, all of it on Linux CI.** Format version marker in `data_dir` and dual-read of the name alphabet, writing base64url going forward; an explicit owner abstraction instead of the `lib.rs` statics; name-length enforcement at `lookup`/`create`/`rename`. This PR already adds the test that pins the separator invariant (`test_encrypt_file_name_contains_no_path_separator`); the rest of M0 is the next PR.

**M1 — Windows build and read-only mount.** `cargo check --target x86_64-pc-windows-msvc` in CI; `windows.rs` as a third `cfg` arm; a `run` path that is not Linux-gated; WinFsp `lookup`/`getattr`/`readdir` over a directory created on Linux that contains substituted names. Acceptance: enumeration shows the right names, a case-only lookup returns not-found rather than the wrong entry, an over-long name returns the name-too-long status.

**M2 — reads and writes.** Full read/write through the encrypted IO, flush at `Cleanup`, metadata writes with retry under a running indexer. Acceptance: a 1 GB file round-trips byte-identically, no `EIO` during a full-directory copy with indexing enabled.

**M3 — mutation, permissions, lifecycle.** `create`/`unlink`/`rename`/`setattr`, the permission model decided and documented, unmount on console close, stale-mount detection, CI matrix. Acceptance: the manual QA script in `docs/readme/Testing.md` passes on Windows with the permission model written down as intended behaviour.

## 5. Open questions for the maintainer

1. Is a one-way format bump acceptable for the name alphabet, or must old directories keep being written in the old encoding until a later release?
2. For the first Windows milestone, is a single-user model acceptable (mounting user owns everything, only the read-only bit enforced), with ACL mapping deferred?
3. Should the Windows CLI mount on demand like the Linux binary, or is a background service the intended shape?

## 6. What was not verified

No Windows machine was available and no Windows build was produced. F2, F5, F6 and F7 depend on Windows API behaviour that must be confirmed in M1/M2; they are listed with the check that would confirm or refute them. Everything else is cited to the source, and the separator invariant is covered by the test added here.
