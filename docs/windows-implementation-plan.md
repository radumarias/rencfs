# Windows implementation plan (research)

Status: research + skeleton. Windows does **not** mount yet. This document
records what was verified in the current codebase, what this change adds,
and the exact remaining step, so the next contributor does not have to
redo the investigation.

## What exists today (verified in tree)

- `src/mount.rs` already abstracts mounting behind the `MountPoint` trait
  (`new(mountpoint, data_dir, password_provider, cipher, allow_root,
  allow_other, read_only)` + `async mount() -> FsResult<MountHandle>`),
  with `MountHandleInner: Future<Output = io::Result<()>>` and
  `async unmount()`. A Windows backend therefore needs **no trait change**.
- Linux is the only real backend (`src/mount/linux.rs`, `fuse3`).
  `Cargo.toml` already scopes it correctly:
  `[target.'cfg(target_os = "linux")'.dependencies] fuse3 = ...`.
  The Windows dependency should be scoped the same way:
  `[target.'cfg(windows)'.dependencies]`.
- Every non-Linux OS, including Windows, fell through to
  `src/mount/dummy.rs`, which only returns
  `FsError::Other("Dummy implementation")`.
- `EncryptedFs` / crypto are platform-independent Rust; nothing in the
  encryption layer needs to change for Windows. The port is a mount
  adapter problem, not a format problem, so a data directory created on
  Linux should stay readable on Windows if path handling (below) is right.

## What this change adds

- `src/mount/windows.rs`: a dedicated Windows `MountPointImpl` with
  - `validate_mountpoint()`: pure, unit-tested validation — drive-letter
    (`R:\`) vs. directory mountpoint, rejection of relative and UNC
    (`\\server\share`) mountpoints, and case-insensitive overlap
    rejection between mountpoint and `data_dir` (Windows paths are
    case-insensitive, so `C:\Data` vs `c:\data\mount` must collide);
  - an explicit `FsError::Other("Windows mounting is not implemented
    yet (WinFsp adapter pending); ...")` instead of the dummy message,
    after logging whether the mountpoint itself was valid.
- `src/mount.rs`: `#[cfg(target_os = "windows")] mod windows;`, and the
  dummy backend is now `#[cfg(not(any(linux, windows)))]`.

## Remaining step: the WinFsp adapter

WinFsp is the recommended backend: it is the maintained Windows
user-mode filesystem framework (the FUSE analogue), ships a signed
kernel driver, and has Rust bindings (`winfsp` crate). Dokan is the
main alternative; it was not chosen because its maintenance and driver
signing story have been less consistent.

Implementation checklist, in order:

1. Add the WinFsp Rust binding under
   `[target.'cfg(windows)'.dependencies]` only. Document that end users
   must install the WinFsp runtime separately; detect its absence at
   startup and return an actionable error (download link), not a panic.
2. In `windows.rs::mount()`, construct `EncryptedFs` exactly as
   `linux.rs` does, then start a WinFsp file-system host on the
   validated mountpoint. Keep the host handle inside
   `MountHandleInnerImpl`; `unmount()` stops the host, and the
   `Future` impl resolves when the host exits (mirroring how the Linux
   handle wraps the FUSE session).
3. Map callbacks to `EncryptedFs` operations:

   | WinFsp callback | EncryptedFs side |
   |---|---|
   | `get_security_by_name` / `open` | lookup + metadata |
   | `create` | create file/dir (respect `read_only`) |
   | `read` / `write` | decrypted read / encrypted write at offset |
   | `read_directory` | list entries |
   | `rename` | rename (handle case-only renames specially) |
   | `set_delete` / `cleanup` | unlink / rmdir |
   | `set_basic_info` / `set_file_size` | timestamps / truncate |
   | `flush` | flush buffers |

4. Translate errors to NTSTATUS codes (`STATUS_OBJECT_NAME_NOT_FOUND`,
   `STATUS_ACCESS_DENIED`, `STATUS_DISK_FULL`, ...) in one helper;
   do not leak `FsError` debug strings to Windows.
5. Path semantics that differ from Linux and must be decided explicitly:
   - case-insensitive lookup, case-preserving storage;
   - reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`...), trailing
     dots/spaces, and `:` (alternate data streams) must be rejected or
     escaped on create;
   - `allow_root` / `allow_other` have no direct equivalent: map them to
     WinFsp security descriptors or document them as ignored on Windows;
   - symlinks require privileges / Developer Mode: return a clear error
     instead of silently creating a regular file.
6. `umount()` in `src/mount.rs` shells out to the Unix `umount` command;
   gate it with `#[cfg(unix)]` and provide a Windows path that stops the
   WinFsp host instead.

## Testing

- Unit: `validate_mountpoint` tests already in `windows.rs` (run on a
  Windows target; they need no WinFsp install).
- CI: add a `windows-latest` job running `cargo test` and
  `cargo clippy --all-targets`. This is also what will catch
  `cfg(windows)` compile errors that Linux CI cannot see.
- Manual (requires WinFsp runtime): mount on a drive letter and on an
  empty NTFS directory; create/read/write/rename/delete files; verify a
  data directory created on Linux opens on Windows and vice versa;
  verify clean unmount and that a second mount on the same letter fails
  with a clear error.

## Risks / open questions

- Driver/runtime distribution: users must install WinFsp; bundling it in
  an installer is a packaging decision for the maintainer.
- Performance: per-callback overhead plus encryption; benchmark against
  the Linux FUSE path before promising parity.
- Antivirus / Windows Search indexing of the mounted volume can cause
  unexpected opens; consider documenting exclusions.
