# Windows support (WinFsp) — implementation research

This document scopes **native Windows support** for rencfs, tracking
[radumarias/rencfs#3](https://github.com/radumarias/rencfs/pull/3) (Windows
WinFsp support, $42 Opire bounty).

> **Status:** research / milestone-1 skeleton only. This is **not** a claim
> that rencfs mounts on Windows today. The `src/mount/windows.rs` module added
> alongside this note is a typed, compile-only adapter that returns a clear,
> documented error instead of silently exiting. The real WinFsp bridge is
> deferred to a follow-up milestone once the backend and licensing questions
> below are agreed with the maintainer (`@radumarias`).

## 1. Goal

Let Windows users run `rencfs mount -m <MOUNT_POINT> -d <DATA_DIR>` on a
native Windows host, backed by **WinFsp** (the closest Windows analogue to
libfuse), with the existing `EncryptedFs` layer doing the encryption and the
on-disk format unchanged.

## 2. Backend choice — WinFsp recommended

| Backend | Verdict | Reason |
|---|---|---|
| **WinFsp** | **Recommended** | Closest analogue to libfuse/FUSE: a user-mode file system driver (`winfsp.sys`) with a `FileSystemContext`/callback API in C, usable from Rust via FFI. Actively maintained, widely used (WinFsp, sshfs-win, etc.). |
| Dokan | Fallback | Similar user-mode driver model, but smaller ecosystem and less active than WinFsp. Keep as a documented fallback if WinFsp licensing proves unacceptable. |
| ProjFS (Windows projected filesystem) | Rejected | Kernel-driven, designed for placeholders/cloud providers, not a general FUSE-like encrypted FS; complex to drive from Rust. |
| WSL2 | Rejected | Runs rencfs under Linux inside WSL, not native Windows; requires WSL installed and a Linux kernel; out of scope for "native Windows". |

## 3. Licensing checkpoint (maintainer sign-off needed)

rencfs is dual-licensed **MIT OR Apache-2.0** (both OSI-approved, permissive).

WinFsp itself is **GPLv3 with a FOSS Exception** (the exception permits linking
against the WinFsp driver / redistributing the driver as part of a larger work
under certain conditions). Key consequences:

* The intended integration path (Rust FFI to the installed WinFsp driver,
  `delay-load` of `winfsp.dll` at runtime, **not** vendoring WinFsp binaries or
  source into this repo) is compatible with a permissive-licensed crate, but the
  maintainer should confirm the exact wording of the FOSS Exception as shipped.
* **Do not vendor WinFsp binaries or source under rencfs' license.** The Windows
  dependency must remain opt-in (behind a cargo feature) and the WinFsp DLL must
  be installed separately by the user (see smoke test).
* No crypto changes, no on-disk format changes, no effect on Linux/macOS builds.

## 4. Build shape — `cfg(windows)` + cargo feature + delay-load

* `cargo build` / `cargo check` on **Linux is unchanged** — `fuse3` stays the
  only platform dependency, and no Windows headers are required to build the
  crate on Linux.
* Windows-only code lives behind `#[cfg(target_os = "windows")]`.
* A `winfsp` cargo feature (off by default) gates the real WinFsp FFI bindings
  (`winapi` / `windows-rs` style declarations). With the feature off, the
  Windows module is std-only and compiles on any Windows target.
* The WinFsp DLL is **delay-loaded at runtime** (never a link-time hard
  dependency), so the CLI still starts on machines without WinFsp installed and
  returns a clear "install WinFsp" error from `src/mount/windows.rs`.

Cargo.toml sketch:

```toml
[features]
default = []
winfsp = []

[target.'cfg(target_os = "windows")'.dependencies]
# WinFsp FFI bindings — enabled only with --features winfsp.
# See docs/readme/Windows.md for the licensing checkpoint before enabling.
winapi = { version = "0.3.9", optional = true,
           features = ["winnt", "winerror", "fileapi", "handleapi", "winbase"] }
```

## 5. Module architecture — `src/mount/windows.rs`

`src/mount/windows.rs` mirrors the existing `src/mount/linux.rs` adapter:
* `MountPointImpl` implements `crate::mount::MountPoint` (same constructor as
  `linux.rs`/`dummy.rs`).
* `MountHandleInnerImpl` implements `crate::mount::MountHandleInner` +
  `Future<Output = io::Result<()>>`.
* `mount()` returns a clear `FsError::Other(...)` pointing to this document
  until the real bridge lands (milestone 1).

`src/mount.rs` selects the backend:

```rust
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{MountHandleInnerImpl, MountPointImpl};

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
use windows::{MountHandleInnerImpl, MountPointImpl};

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod dummy;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
use dummy::{MountHandleInnerImpl, MountPointImpl};
```

`main.rs` lets Windows run the shared CLI (`run::run()`), so `rencfs mount` on
Windows reaches the mount path and fails with the documented message instead of
exiting early.

`mount::umount()` is Windows-safe (no-op / `Ok(())` on Windows since there is no
FUSE mount to tear down yet).

## 6. Operation mapping — WinFsp callback → EncryptedFs method

rencfs is inode-addressed (`ROOT_INODE = 1`, `u64`) while WinFsp callbacks
arrive as UTF-16 paths. The dispatcher must keep a path ↔ inode table and
translate each callback:

| FUSE3 handler (`src/mount/linux.rs`) | WinFsp callback equivalent | rencfs `EncryptedFs` method | Notes |
|---|---|---|---|
| `init` | `CreateVolume` / volume mount | — | Initialize path↔inode table, root = inode 1 |
| `destroy` | `CleanupVolume` | — | Flush caches |
| `lookup` | `Create` (with `FILE_OPEN`) or `GetFileInfo` | `get_attr` + `find_by_name` | Resolve name → inode under a parent |
| `getattr` | `GetFileInfo` | `get_attr` | Return `FileAttr` as Windows file attributes |
| `setattr` | `SetFileInformation` / `SetBasicInfo` | `set_attr` | Permissions/time/size |
| `mknod`/`create`/`mkdir` | `Create` (`FILE_CREATE`) | `create` | Create file or directory |
| `unlink` | `Cleanup` with `FspCleanupDelete` | `remove_file` | **Deletion happens in Cleanup, not an unlink callback** |
| `rmdir` | `Cleanup` with `FspCleanupDelete` (dir) | `remove_dir` | Same cleanup-delete path |
| `rename` | `SetRenameInformation` (`ReplaceIfExists`) | `rename` | Honour `ReplaceIfExists` |
| `open` | `Create` (`FILE_OPEN`) | `open` | Return file handle |
| `read` | `Read` | `read` | |
| `write` | `Write` | `write` | |
| `flush` | `Cleanup` (handle close) | `flush` | |
| `release` | `Close` | `release` | |
| `opendir` / `readdir` | `EnumerateDirectory` / `GetFileInfo` | `read_dir` / `read_dir_plus` | |
| `releasedir` | `Close` (dir handle) | — | |
| `access` | `GetFileInfo` / access check | `get_attr` + `check_access` | |
| `statfs` | `GetVolumeInformation` | stub | Return fixed stats |
| `copy_file_range` | — | `copy_file_range` | `STATUS_NOT_SUPPORTED` if not implemented |

Two places where semantics genuinely differ from FUSE3:
1. **Deletion** happens in `Cleanup` (with `FspCleanupDelete`), not in an
   `unlink` callback.
2. **Rename** must honour `ReplaceIfExists`.

## 7. Windows metadata decisions (milestone 1)

* **Case-sensitive** — keep rencfs case-sensitive; do not silently fold case
  (Windows is usually case-insensitive, but rencfs' encrypted names are opaque).
* Return `STATUS_NOT_SUPPORTED` for NTFS features rencfs does not model:
  alternate data streams, reparse points, symbolic links, hard links, oplocks,
  compression, encryption (EFS), SID/DACL ownership beyond the Unix-style perm
  bits already in `FileAttr`.
* `FileAttr.uid`/`gid`/`perm` map to basic read-only/hidden/archive attributes
  only; no full ACL/DACL support in milestone 1.
* Timestamps: convert between `SystemTime` (Unix epoch) and WinFsp `FILETIME`
  (100-ns intervals since 1601-01-01) in the dispatcher.

## 8. Build/CI plan

* Linux CI (existing): unchanged (`cargo check --all`, tests).
* Windows CI (free GitHub Actions `windows-latest` runner):
  * `cargo check --all-targets` (default features — std-only Windows module).
  * `cargo check --all-targets --features winfsp` (optional, validates the FFI
    declarations compile; runtime still needs WinFsp installed).
  * Add `windows-latest` to the build/test matrix; mark Windows as
    "compiles, runtime not yet implemented" until milestone 2.
* No paid infrastructure required.

## 9. Manual smoke test (Windows host with WinFsp installed)

1. Install [WinFsp](https://winfsp.dev/) (rel. stable).
2. `cargo build --release` on Windows (`x86_64-pc-windows-msvc`).
3. `rencfs mount -m C:\mnt\rencfs -d C:\data\rencfs` → expect the documented
   "Windows (WinFsp) backend not yet implemented ... see docs/readme/Windows.md"
   error and a non-zero exit (milestone 1 acceptance).
4. (Milestone 2+) With `--features winfsp` and WinFsp installed: mount succeeds,
   create/read/write/list files under the mount point, then unmount; verify
   encrypted contents in the data dir.

## 10. Milestones

* **M1 (this PR):** `src/mount/windows.rs` skeleton + this research doc +
  `mount.rs`/`main.rs`/`Cargo.toml` wiring + README link. Clear documented error
  on Windows; compiles on Linux unchanged. ✅ (this PR)
* **M2:** Real WinFsp `FileSystemContext` bridge behind `--features winfsp`:
  path↔inode table, FILETIME conversion, `FsError`→NTSTATUS mapping, handler
  dispatch for `Create`/`GetFileInfo`/`ReadDirectory` (read-only mount).
* **M3:** Full read/write mount parity with Linux (create, read, write, delete,
  rename, mkdir, rmdir) plus smoke-test CI.

## 11. Acceptance criteria for a truthful first implementation PR

* [ ] Does **not** claim rencfs mounts on Windows today.
* [ ] `cargo check --all` passes on Linux unchanged.
* [ ] Windows module compiles (`std`-only) on `x86_64-pc-windows-msvc`.
* [ ] `rencfs mount` on Windows prints a clear error pointing to this doc and
  exits non-zero (no silent exit, no panic).
* [ ] `docs/readme/Windows.md` covers backend/licensing/build-shape/operation
  mapping/metadata/CI/smoke test/milestones/acceptance criteria.
* [ ] WinFsp binaries/sources are **not** vendored under rencfs' license;
  dependency is opt-in behind a cargo feature.
