# Windows Support Implementation Research

This document records research for adding Windows native mount support to rencfs. It is
**research, not an implementation**. It documents the recommended backend, licensing
checkpoints, dependency shape, architecture mapping, metadata decisions, build/CI plan,
and acceptance criteria for a truthful first implementation PR.

## Scope

- Adds Windows support research only. rencfs still mounts only via FUSE on Linux today.
- No Windows runtime validation is claimed. The PR adds the research baseline so a
  future implementation PR can be written against it.

## 1. Recommended backend and alternatives considered

### Recommended: WinFsp

[WinFsp](https://github.com/winfsp/winfsp) (Windows File System Proxy) is the
de-facto FUSE equivalent for Windows. It provides:

- A kernel-mode file system driver (FSD) plus a user-mode DLL.
- Native, FUSE2, FUSE3, and .NET APIs.
- Support for Windows 7 through Windows 11 on x86, x64, and ARM64.
- A FUSE-compatible API surface that maps closely to the fuse3 crate used by
  `src/mount/linux.rs`.

WinFsp is the most mature, widely used, and best-documented user-mode file system
platform for Windows. It is the natural counterpart to FUSE on Linux.

### Alternatives considered

| Alternative | Assessment |
|-------------|------------|
| **WinFsp Native API** | WinFsp's own C API, different from FUSE. Would require writing a completely new mount abstraction rather than reusing the fuse3 patterns from `linux.rs`. More work, less code reuse. |
| **Dokany** | Another Windows user-mode file system SDK. Similar capabilities to WinFsp but smaller community and less Rust ecosystem integration. Not recommended. |
| **CBFS Connect** | Commercial, closed-source. Violates rencfs's FLOSS-only stance and adds cost. Not recommended. |
| **ImDisk / RAM disk tools** | Block-level, not file-system-level. Not suitable for mounting an encrypted directory tree. Not recommended. |
| **WSL2 + FUSE** | Runs Linux inside Windows; requires WSL2 and a Linux kernel. Not a native Windows solution. Not recommended for a Windows-native mount. |

### Decision

**Use WinFsp** with its FUSE-compatible API, so the Windows mount implementation can
mirror the Linux fuse3-based implementation in `src/mount/linux.rs` as closely as
possible.

## 2. WinFsp licensing and attribution checkpoint

### WinFsp license

WinFsp is distributed under **GPLv3** with a special exception for
Free/Libre and Open Source Software (FLOSS). The exception grants:

1. Permission to link with a platform-specific WinFsp DLL
   (`winfsp-a64.dll`, `winfsp-x64.dll`, `winfsp-x86.dll`, `winfsp-msil.dll`).
2. Permission to distribute unmodified binary releases of the WinFsp installer.

### Conditions (from the exception)

The linked software must:

1. Be distributed under a license satisfying the [Free Software Definition](https://www.gnu.org/philosophy/free-sw.en.html) v1.141 or the [Open Source Definition](https://opensource.org/osd).
2. Include the copyright notice **"WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos"** and a link to the WinFsp repository in user-interface and user-facing documentation.
3. Not be linked or distributed with proprietary (non-FLOSS) software.

### rencfs license compatibility

rencfs is dual-licensed under **MIT OR Apache-2.0** (`LICENSE-MIT`, `LICENSE-Apache-2.0`).
Both MIT and Apache-2.0 satisfy the FSD and OSD, so rencfs qualifies for the WinFsp
FLOSS exception.

### Attribution required in rencfs

If rencfs ships a WinFsp-backed Windows mount:

- Add the WinFsp copyright notice and repository link to `README.md` and any
  user-facing Windows documentation.
- Document the GPLv3 + FLOSS exception relationship in `docs/` or a `THIRD_PARTY_NOTICES`
  file.
- Keep rencfs MIT OR Apache-2.0 (do not relicense under GPLv3; the exception permits
  linking, not relicensing).

### Alternative if attribution is undesirable

A commercial WinFsp license is available from Bill Zissimopoulos, which removes the
FLOSS attribution conditions. This is a future option only; the FLOSS path is
sufficient for the initial research.

## 3. Windows-only dependency and delay-load build shape

### Crate dependencies (Windows-only)

The Windows mount should be gated behind `#[cfg(target_os = "windows")]`. Recommended
crates:

| Crate | Purpose | Condition |
|-------|---------|-----------|
| `winfsp-sys` (new or existing) | Raw FFI bindings to `winfsp.dll` | Windows only, optional feature |
| `winapi` / `windows-sys` | Windows API types and constants | Windows only |
| `fuse3` | Already a dependency; reused for shared types where possible | All platforms |

### Delay-load strategy

WinFsp DLLs are not guaranteed to be present on every Windows machine. The Windows mount
implementation must:

1. **Delay-load `winfsp.dll`** at runtime (not link-time import), so rencfs starts even
   when WinFsp is not installed.
2. Detect WinFsp presence at mount time and return a clear, actionable error if it is
   missing (e.g. "WinFsp is required to mount on Windows; install from https://winfsp.dev").
3. Gate all WinFsp-specific code behind `#[cfg(target_os = "windows")]` so Linux and
   macOS builds are unaffected.

### Feature flag

Add an optional Cargo feature, e.g. `mount-windows`, that enables the Windows mount
module. Default off; users on Windows opt in.

## 4. Proposed `src/mount/windows.rs` architecture

The Windows module should mirror the structure of `src/mount/linux.rs`:

```text
src/mount/windows.rs
  - MountPointImpl: implements crate::mount::MountPoint trait
    - new(...): stores mountpoint, data_dir, password_provider, cipher, flags
    - mount(): delay-loads winfsp.dll, registers file system callbacks, starts mount loop
  - MountHandleInnerImpl: implements crate::mount::MountHandleInner
    - unmount(): signals WinFsp session to stop and unmounts
  - FUSE callback implementations mapped to EncryptedFs operations
  - Directory entry iterators wrapping EncryptedFs::DirectoryEntryIterator
```

### Key differences from Linux

- Uses WinFsp FUSE-compatible callbacks instead of `fuse3::raw::Filesystem`.
- File paths use Windows semantics (backslashes, drive letters, case-insensitive but
  case-preserving, `\?\` extended-length paths).
- NTFS-specific metadata (reparse points, alternate data streams, file attributes) handled
  separately (see section 6).
- Delay-loaded DLL instead of link-time `fuse3` library.

## 5. Operation mapping from WinFsp callbacks to rencfs methods

The WinFsp FUSE API exposes callbacks similar to fuse3. The mapping below shows how each
callback translates to an `EncryptedFs` operation:

| WinFsp/FUSE callback | rencfs `EncryptedFs` method | Notes |
|----------------------|----------------------------|-------|
| `lookup` | `EncryptedFs::lookup` | Resolve a name to an inode |
| `getattr` | `EncryptedFs::getattr` | Return file attributes |
| `setattr` | `EncryptedFs::setattr` | Change size, mode, times |
| `readlink` | `EncryptedFs::readlink` | Read symlink target |
| `mknod` | `EncryptedFs::create` | Create a special file (limited support on Windows) |
| `mkdir` | `EncryptedFs::mkdir` | Create directory |
| `unlink` | `EncryptedFs::unlink` | Remove file |
| `rmdir` | `EncryptedFs::rmdir` | Remove directory |
| `rename` | `EncryptedFs::rename` | Rename/move file or directory |
| `link` | `EncryptedFs::link` | Create hard link (NTFS only) |
| `symlink` | `EncryptedFs::symlink` | Create symlink |
| `open` | `EncryptedFs::open` | Open file for I/O |
| `read` | `EncryptedFs::read` | Read encrypted bytes, decrypt on return |
| `write` | `EncryptedFs::write` | Encrypt bytes, write to storage |
| `flush` | `EncryptedFs::flush` | Flush caches |
| `release` | `EncryptedFs::release` | Close file handle |
| `fsync` | `EncryptedFs::fsync` | Sync to storage |
| `opendir` | `EncryptedFs::opendir` | Open directory for reading |
| `readdir` | `EncryptedFs::readdir` | Read directory entries |
| `readdirplus` | `EncryptedFs::readdirplus` | Read directory entries with attributes |
| `statfs` | Constant `ReplyStatFs` | Return filesystem statistics |
| `create` | `EncryptedFs::create` | Create and open file |
| `access` | `EncryptedFs::access` | Check permissions |
| `ioctl` | Not implemented | Return ENOSYS |

### Callback signature adaptation

WinFsp's FUSE callbacks use WinFsp-specific types (e.g. `WINFSP_FUSE_FILE_INFO`).
Each callback implementation must:

1. Accept WinFsp callback arguments.
2. Translate paths from Windows format to rencfs's internal encrypted-path format.
3. Call the corresponding `EncryptedFs` method.
4. Map `FsError` variants to WinFsp/FUSE errno values (EACCES, ENOENT, EIO, etc., same as
   `linux.rs`).

## 6. Windows metadata decisions and unsupported NTFS features

### Metadata decisions for the first milestone

| Metadata | Decision | Rationale |
|----------|----------|-----------|
| File timestamps | Store and return via `FileAttr` (mtime, atime, ctime) | Matches `EncryptedFs` model; WinFsp can surface them |
| File permissions | Simplified: readable/writable based on mount flags | Windows ACLs are complex; defer full ACL support |
| File attributes (hidden, system, etc.) | Not set in first milestone | Kept simple; can be added later |
| Symlinks | Supported via reparse points or NTFS symlinks | Requires developer mode or admin; document the requirement |
| Hard links | Supported on NTFS volumes | Limited to same volume |
| Alternate Data Streams (ADS) | Not supported in first milestone | Not part of the encrypted file model; document as unsupported |
| Reparse points (junctions, mount points) | Not supported in first milestone | Defer to a later milestone |
| Case sensitivity | Case-insensitive, case-preserving | Matches Windows default; `EncryptedFs` stores names as-is |
| Path separators | Accept both `/` and `\`; normalize to `/` internally | User-friendly Windows paths |

### Unsupported NTFS features (first milestone, documented)

- Alternate Data Streams (ADS)
- File compression and encryption (EFS)
- Sparse files
- Object IDs
- Transactional NTFS (TxF)
- Full ACL/permission inheritance

These are documented limitations, not bugs. A later milestone can add them.

## 7. Build/CI plan and smoke test

### Build configuration

1. Add `windows` target to CI matrix (e.g. `windows-latest` in GitHub Actions).
2. Add `cargo check --target x86_64-pc-windows-msvc` to CI (no need to run tests, just
   verify compilation).
3. Gate the Windows mount module behind `#[cfg(target_os = "windows")]` and the
   `mount-windows` feature flag.
4. Delay-load `winfsp.dll` at runtime; no link-time dependency on WinFsp libraries.

### CI workflow additions (example)

```yaml
jobs:
  check-windows:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo check --target x86_64-pc-windows-msvc --features mount-windows
```

### Manual smoke test (Windows host with WinFsp installed)

1. Install WinFsp (with Developer files) from https://winfsp.dev.
2. Build rencfs with `--features mount-windows`.
3. Create an encrypted data directory: `rencfs init <data-dir>`.
4. Mount: `rencfs mount <mount-letter>: <data-dir> <password>`.
5. Verify: create a file, read it back, unmount, remount, confirm data persists.
6. Verify: mount fails with a clear error when WinFsp is not installed.

## 8. Acceptance criteria for the first implementation PR

A future PR implementing Windows mount support should satisfy:

- [ ] Code compiles on `x86_64-pc-windows-msvc` with `cargo check --features mount-windows`.
- [ ] Linux builds are unaffected (`cargo check` on Linux passes without the feature).
- [ ] `src/mount/windows.rs` implements `crate::mount::MountPoint` and
  `crate::mount::MountHandleInner`.
- [ ] WinFsp DLL is delay-loaded at runtime, not linked at build time.
- [ ] A clear error message is shown when WinFsp is not installed.
- [ ] All WinFsp/FUSE callbacks map to `EncryptedFs` operations per section 5.
- [ ] Unsupported NTFS features are documented, not silently broken.
- [ ] `README.md` and docs include WinFsp attribution (copyright + repo link).
- [ ] License compatibility note (GPLv3 + FLOSS exception vs MIT OR Apache-2.0) is
  recorded in a `THIRD_PARTY_NOTICES` or similar file.
- [ ] Manual smoke test passes on a Windows host with WinFsp installed.

## Related

- Issue: #3 - Windows support implementation research (Opire bounty, $42)
- Linux implementation: `src/mount/linux.rs`
- Dummy (non-Linux) implementation: `src/mount/dummy.rs`
- Mount trait and types: `src/mount.rs`
- WinFsp: https://github.com/winfsp/winfsp
- Opire docs: https://docs.opire.dev
