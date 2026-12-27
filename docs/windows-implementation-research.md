# Windows implementation research

Status: research only. rencfs does not mount on Windows today. On non-Linux
targets `src/mount.rs` selects `src/mount/dummy.rs`, whose `mount()` returns
`FsError::Other("Dummy implementation")`. CI already builds on
`windows-latest` (`.github/workflows/build_and_tests_reusable.yaml`), but the
test and bench steps are skipped there, so a green Windows build currently
proves only that the dummy backend compiles.

This note is written against the current tree (version 0.13.78) and is meant
to be the checklist a first Windows PR is reviewed against. It deliberately
spends most of its length on the places where a Windows backend can silently
disagree with the existing encrypted store, because those are the bugs that
lose data. The callback plumbing is the easy part.

## Recommendation

Use WinFsp's native API through a Rust binding, in a new
`src/mount/windows.rs`, selected in `src/mount.rs` next to the Linux arm:

```rust
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod dummy;
```

The existing seam is already the right one. `MountPoint::new(mountpoint,
data_dir, password_provider, cipher, allow_root, allow_other, read_only)` and
`MountHandle: Future + unmount()` do not need to change for a first version.
`EncryptedFs` (`src/encryptedfs.rs`) is platform-neutral: it is inode-based
(`ROOT_INODE = 1`), async, and already exposes everything a backend needs —
`create`, `find_by_name`, `read_dir`/`read_dir_plus`, `get_attr`, `set_attr`,
`open`, `read`, `write`, `flush`, `release`, `set_len`, `rename`,
`remove_file`, `remove_dir`, `copy_file_range`. No crypto or on-disk format
change is required, and none should be smuggled into the Windows PR: a vault
created on Linux must open on Windows and vice versa.

### Why WinFsp, and what was rejected

| Option | Verdict |
| --- | --- |
| WinFsp (native API) | Recommended. Mature user-mode filesystem driver, signed installer, drive-letter and directory mount points, used by SSHFS-Win and rclone. Callbacks are path-based, which is the main adaptation cost (below). |
| WinFsp FUSE layer | Rejected. It would let us reuse the shape of `src/mount/linux.rs`, but it is a POSIX emulation layer with its own semantics for permissions, case and delete; debugging two emulation layers (FUSE semantics on top of NT semantics) is worse than writing the native mapping once. |
| Dokany | Rejected for now. LGPL/MIT licensing is friendlier, but the project is smaller, releases are less frequent, and several production users migrated Dokan → WinFsp for stability. Revisit only if WinFsp licensing blocks distribution. |
| ProjFS (Windows Projected File System) | Rejected. ProjFS projects a backing store into a directory; it is designed for virtualised source trees (VFS for Git), not for a general encrypted volume with its own metadata, rename and delete semantics. |
| Writing a kernel driver | Rejected. Signing, WHQL/attestation, and crash risk are out of scope for this project. |
| WebDAV / SMB loopback | Rejected as the mount story (could be a separate export feature). Explorer integration, locking and large-file behaviour are poor, and it changes the security model by opening a network listener. |

## Licensing — read this before merging anything

WinFsp itself is GPLv3 with a special exception for Free/Libre and Open
Source Software [1][2]. The exception grants, in summary:

1. permission to link with a platform-specific WinFsp DLL
   (`winfsp-x64.dll`, `winfsp-a64.dll`, `winfsp-x86.dll`, `winfsp-msil.dll`);
2. permission to distribute unmodified binary releases of the WinFsp
   installer;

provided the software is distributed under a license satisfying the Free
Software Definition or the Open Source Definition, includes the copyright
notice "WinFsp - Windows File System Proxy, Copyright (C) Bill
Zissimopoulos", and is not linked or distributed with proprietary software.

rencfs is `MIT OR Apache-2.0` (see `Cargo.toml`), which satisfies the
definition requirement, so the exception is available. Concretely, a Windows
release must:

- carry the WinFsp copyright notice in the binary distribution (about text,
  installer, and `LICENSE` notices file) — this is a condition of the
  exception, not a courtesy;
- not bundle the WinFsp DLL modified, and not statically link WinFsp into a
  proprietary product; shipping the unmodified official installer, or asking
  the user to install WinFsp from winfsp.dev, are both within the exception;
- keep rencfs itself FLOSS in any combined distribution. A future closed
  source edition could not use the exception and would need the commercial
  license [3].

Two traps to check in review:

- **The Rust binding's own license is separate from WinFsp's.** The
  `winfsp` crate (SnowflakePowered/winfsp-rs) is LGPL-3.0 [4]. LGPL code
  linked into rencfs brings relinking obligations for binary distribution.
  The `winfsp_wrs` crate used by some prototype PRs must have its license
  verified from its repository before it is adopted; do not assume it is
  MIT/Apache just because it is on crates.io. Record the chosen binding, its
  version and its license in this file when the dependency lands.
- **Delay-loading is a licensing-adjacent technical requirement.** WinFsp
  must be delay-loaded so `rencfs.exe` still starts (for `--help`, password
  change, etc.) on a machine without WinFsp installed, and so the DLL is
  resolved from the installed WinFsp location rather than a copy shipped
  beside the exe. With winfsp-rs this is `winfsp::build::winfsp_link_delayload()`
  called from `build.rs`, and the crate documents it as required [4].

## Dependency and build shape

Mirror the Linux arm of `Cargo.toml`:

```toml
[target.'cfg(target_os = "linux")'.dependencies]
fuse3 = { version = "0.8.1", features = ["tokio-runtime", "unprivileged"] }

[target.'cfg(target_os = "windows")'.dependencies]
winfsp = "..."   # pin exact version once chosen; record license above
```

Plus a `build.rs` that is a no-op off Windows:

```rust
fn main() {
    #[cfg(target_os = "windows")]
    winfsp::build::winfsp_link_delayload();
}
```

Notes:

- MSVC target only (`x86_64-pc-windows-msvc`, later
  `aarch64-pc-windows-msvc`). Do not promise GNU/MinGW builds.
- `panic = "abort"` is set in `[profile.release]`. A panic inside a WinFsp
  callback therefore kills the process and drops the mount. Every callback
  must be panic-free by construction: no `unwrap()` on paths, names or
  attributes coming from the OS. `src/mount/linux.rs` currently unwraps
  `name.to_str()` in several places; that pattern must not be copied.
- `src/run.rs` shells out to the Unix `umount` command in `mount::umount()`
  (`src/mount.rs`) for `--umount-on-start` and shutdown. On Windows that
  function must become a no-op (or use the WinFsp mount-point removal API);
  the handle's own `unmount()` is the real path, exactly as on Linux.
- `allow_root` / `allow_other` have no direct Windows meaning. Map them to
  the security descriptor described below, and document that the flags are
  accepted but interpreted differently. Silently ignoring a security flag is
  how a vault ends up readable by every local user.

## Proposed module layout

```text
src/mount/windows.rs   MountPointImpl, MountHandleInnerImpl, EncryptedFsWinFsp
                       (the FileSystemInterface/FileSystemContext impl)
src/mount/windows/     (only if windows.rs grows past ~1200 lines, as linux.rs did)
  path.rs              NT path -> Vec<component>, component validation
  security.rs          security descriptor synthesis from FileAttr
  status.rs            FsError -> NTSTATUS mapping, one place, tested
```

`EncryptedFsWinFsp` holds `Arc<EncryptedFs>` exactly like `EncryptedFsFuse3`
in `src/mount/linux.rs`, plus a dedicated Tokio runtime. WinFsp callbacks are
synchronous and arrive on dispatcher threads; `EncryptedFs` is async. The
bridge is `runtime.block_on(...)` per callback, with two rules:

1. The runtime must not be the one the CLI is already running on, or
   `block_on` inside a callback deadlocks against work queued on the same
   runtime. Own a multi-thread runtime in the backend, name its threads
   (`rencfs-winfsp`), and shut it down after the dispatcher stops.
2. `EncryptedFs` itself spawns work on internal runtimes (see the `NOD_RT`
   usage in `create`). That is fine, but it means a callback can block a
   WinFsp dispatcher thread for the duration of a crypto write. Configure
   enough dispatcher threads, and measure with a large file copy before
   tuning anything.

## The hard part: paths, names and case

Linux FUSE is inode-based: `lookup(parent, name)`, then everything by inode.
WinFsp's native API is path-based: callbacks receive a full NT path such as
`\dir\file.txt`, and the file context we return from `open`/`create` is the
only handle state. So the backend needs a path resolver:

```text
resolve(path) -> FileAttr
  components = split path on '\', drop the leading empty component
  ino = ROOT_INODE (1)
  for each component: attr = fs.find_by_name(ino, component)?  // None => not found
                      ino = attr.ino
  return attr
```

`find_by_name` hashes the name (`crypto::hash_file_name`) and reads the hash
entry under the parent's contents directory. Resolution is therefore one
decrypt-and-read per path component, per callback, with no path cache in
`EncryptedFs` today. Explorer issues many metadata calls per file, so a
small, short-TTL path → inode cache in the backend is likely needed; it must
be invalidated on rename/delete/create through the same backend, and it must
never be trusted across an unmount. Measure first, cache second, and write
the invalidation rules down in the PR.

### Case sensitivity is a data-integrity decision

`hash_file_name` hashes the exact name, and `validate_filename` only rejects
`/` and `\`. A vault created on Linux can therefore contain both `Notes.txt`
and `notes.txt` in one directory. Windows volumes are normally
case-insensitive and case-preserving: Explorer will treat those as the same
file, and opening one may return the other.

Pick one behaviour and document it in the README before shipping:

- **Option A (recommended for v1): declare the volume case-insensitive**
  (do not set `CaseSensitiveSearch` in the volume parameters), and make
  lookup/create compare case-insensitively by scanning `read_dir` when the
  exact-hash lookup misses. Creating `notes.txt` when `Notes.txt` exists
  returns `STATUS_OBJECT_NAME_COLLISION`. A Linux vault that already
  contains case-colliding names will show both in listings but only one will
  be openable by path; that limitation must be stated, not discovered.
- **Option B: declare case-sensitive search.** Windows 10+ supports
  per-directory case sensitivity, but most Windows applications assume
  insensitivity and break in confusing ways. Not recommended for a vault
  aimed at normal desktop use.

Either way, name validation on create/rename must reject what NTFS rejects
and `validate_filename` currently allows: `< > : " | ? *`, control
characters, trailing dots and spaces, and reserved device names (`CON`,
`PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without an
extension). Reject with `STATUS_OBJECT_NAME_INVALID`; do not silently rename
user files. Component length: NTFS allows 255 UTF-16 code units per
component; the encrypted name on disk is longer than the plain name, so the
backend should enforce a plain-name limit that keeps the stored name within
the host filesystem's limits and return `STATUS_OBJECT_NAME_INVALID` (or
`STATUS_NAME_TOO_LONG` where the binding exposes it) instead of an I/O error
from deep inside `EncryptedFs`.

Names are `SecretString` in `EncryptedFs`; the backend converts UTF-16 from
WinFsp to `String` at the boundary and must handle unpaired surrogates by
rejecting the name, not by lossy conversion — a lossy name hashes differently
and the file becomes unfindable.

## Callback → EncryptedFs mapping

WinFsp requires at minimum `GetSecurityByName`, `Open` and `Close` [5].
The full first-milestone mapping, using current `EncryptedFs` method names:

| WinFsp callback | rencfs implementation | Notes |
| --- | --- | --- |
| `get_volume_info` | Static sizes derived from the data-dir volume; label `rencfs` | Do not copy the Linux `STATFS` constants (1 block, 0 free): Explorer shows a full disk and some apps refuse to write. Report the host volume's free space for `data_dir`. |
| `get_security_by_name` | `resolve(path)` → attributes + synthesized security descriptor | The access-check entry point. Returning no descriptor disables checks; do not do that. See Security below. |
| `create` | Resolve parent, validate name, `fs.create(parent, name, CreateFileAttr{kind, perm: 0o644/0o755, ..}, read, write)` | Honour `FILE_DIRECTORY_FILE` for directories. `CreateFileAttr.uid/gid` are meaningless on Windows; store 0 and rely on the descriptor. |
| `open` | `resolve(path)`, then `fs.open(ino, read, write)` → file context `{ ino, fh }` | Directories get a context with no handle (`fh = 0`); `read_dir` needs the inode. |
| `overwrite` | `fs.set_len(ino, 0)` then treat as open-for-write | Only called for supersede/overwrite dispositions. |
| `read` | `fs.read(ino, offset, buffer, fh)` | Short read at EOF is success with fewer bytes, not an error. |
| `write` | `fs.write(ino, offset, buf, fh)`; append mode = write at current `get_attr().size` | `WriteToEndOfFile` must be handled explicitly or appends corrupt offsets. |
| `flush` | `fs.flush(fh)` | Also called with no context to flush the volume: succeed as a no-op. |
| `get_file_info` | `fs.get_attr(ino)` → `FileInfo` | Map `crtime/mtime/atime` to FILETIME (100 ns ticks since 1601); clamp pre-1601 and overflow instead of wrapping. |
| `set_basic_info` | `fs.set_attr(ino, SetFileAttr{atime, mtime, crtime, ..})` | `-1` timestamps mean "do not change" in NT semantics; `0` means set to now for some fields. Translate, don't pass through. |
| `set_file_size` | `fs.set_len(ino, size)` | Allocation-size calls (`SetAllocationSize`) may be accepted as no-ops; end-of-file calls must truncate/extend. |
| `can_delete` | Resolve; directory must be empty (`fs.len(ino) == 0`), read-only mount → `STATUS_MEDIA_WRITE_PROTECTED` | Cheap check only; the real delete happens in `cleanup`. |
| `cleanup` | If delete flag set: `fs.remove_file(parent, name)` / `fs.remove_dir(parent, name)`; apply pending timestamp/archive-bit updates | This is the Windows delete model: delete-on-close. See below. |
| `close` | `fs.release(fh)` if `fh != 0` | Must not fail the close if release errors; log instead. |
| `rename` | Resolve old parent + new parent, `fs.rename(old_parent, old_name, new_parent, new_name)` | Replace semantics differ; see below. |
| `get_security` | Synthesized descriptor for the open file | Same synthesis as `get_security_by_name`. |
| `set_security` | `STATUS_NOT_SUPPORTED` in v1 (documented) | Accepting and ignoring ACL changes would lie to the user. Failing loudly is better. |
| `read_directory` | `fs.read_dir(ino)` / `read_dir_plus`, honour pattern and marker | Must emit `.` and `..` only if the volume parameters say so; marker is the last returned name, and resuming must not restart from zero on large directories. |
| `get_dir_info_by_name` | `find_by_name(parent_ino, name)` → `DirInfo` | Optional but Explorer-heavy; implement in v1, it is cheap given the resolver. |
| `get_stream_info`, reparse points, EA | Not implemented; do not advertise the features in volume parameters | ADS/reparse/EA are unsupported in v1 (see Metadata). |

Error mapping (`FsError` → NTSTATUS) belongs in one function with unit
tests: `NotFound`/`InodeNotFound` → `STATUS_OBJECT_NAME_NOT_FOUND` (path
variant when a parent component is missing), `AlreadyExists` →
`STATUS_OBJECT_NAME_COLLISION`, `NotEmpty` → `STATUS_DIRECTORY_NOT_EMPTY`,
`ReadOnly` → `STATUS_MEDIA_WRITE_PROTECTED`, `InvalidInput` →
`STATUS_OBJECT_NAME_INVALID`, everything else → `STATUS_UNEXPECTED_IO_ERROR`
with the original error logged. Never leak host paths or crypto details in
error strings shown to Windows.

### Delete and rename semantics do not match POSIX

- **Delete:** Windows marks a file delete-pending at `cleanup` when the last
  handle with delete access closes; the name disappears then, not at
  `DeleteFile` call time. `EncryptedFs::remove_file`/`remove_dir` remove
  immediately. The backend must therefore defer: record the intent in the
  file context, keep serving reads on still-open handles, and call
  `remove_*` from `cleanup`. Deleting a file that another handle has open
  without delete sharing must fail with `STATUS_SHARING_VIOLATION` — WinFsp
  and the FSD handle much of this, but the backend must not delete the inode
  out from under an open `fh`, because `EncryptedFs` handles reference
  inodes directly.
- **Rename:** `EncryptedFs::rename` overwrites an existing target (removing
  its directory entry, refusing only a non-empty directory). Windows rename
  with replace is only allowed when the caller asked for it, and replacing a
  directory is not allowed at all. The backend must check the replace flag
  itself and return `STATUS_OBJECT_NAME_COLLISION` when replace was not
  requested, instead of inheriting the POSIX overwrite behaviour. Case-only
  renames (`Notes.txt` → `notes.txt`) must work under Option A above even
  though the names compare equal.

## Security descriptor synthesis

`FileAttr` carries Unix `perm/uid/gid`. Windows wants a security descriptor.
For a single-user encrypted vault the honest v1 model is:

- Owner = the user running rencfs; DACL grants that user full access.
- `allow_other` → additionally grant Authenticated Users read (and write only
  if the mount is not read-only). `allow_root` has no equivalent; document
  it as ignored on Windows, or map it to granting SYSTEM full access, which
  some backup tools need. Pick one, document it.
- Read-only mount → deny write/delete in the DACL as well as returning
  `STATUS_MEDIA_WRITE_PROTECTED` from mutating callbacks. Belt and braces:
  Explorer checks the descriptor before it ever calls us.
- The Unix `perm` bits are preserved in the store for Linux round-tripping
  but are not enforced on Windows in v1. Say so in the README; do not invent
  a perm→ACL translation that only looks right.

This is also where the "vault readable by everyone on the machine" failure
mode lives, so the smoke test below includes checking access from a second
local account.

## NTFS metadata decisions for v1

| Feature | v1 decision |
| --- | --- |
| Case | Case-insensitive, case-preserving (Option A above). |
| Timestamps | `crtime` → CreationTime, `mtime` → LastWriteTime, `atime` → LastAccessTime, `ctime` → ChangeTime. All already stored in `FileAttr`. |
| Attributes | Directory vs file from `FileType`; read-only attribute reflects mount read-only, not per-file state. Hidden/system/archive bits are not stored; archive bit set on write may be accepted and dropped, documented. |
| Permissions/ACLs | Synthesized descriptor (above); `set_security` unsupported. |
| Alternate data streams | Unsupported. A name containing `:` is rejected by name validation, which also blocks ADS syntax. Do not advertise stream support. |
| Reparse points / symlinks / junctions | Unsupported. `FileType` has only `Directory` and `RegularFile` today (symlink is commented out), so there is nothing to map. Creating a symlink fails with `STATUS_NOT_SUPPORTED`. |
| Hard links | Unsupported (`nlink` is stored but link creation is not exposed). |
| Extended attributes | Unsupported. |
| File IDs | `FileAttr.ino` is stable and unique; expose it as the file index so applications that track identity (backup, sync) behave. |
| Sparse/compressed/encrypted attributes | Never advertise; the encryption is ours, not NTFS EFS, and claiming `FILE_ATTRIBUTE_ENCRYPTED` invites Windows to try EFS operations. |
| Volume serial / label | Stable serial derived from the vault (not random per mount), label `rencfs`. |

## Build and CI plan

CI already runs `windows-latest`; the work is to make it meaningful:

1. Install WinFsp in the Windows job before building/running tests, using the
   official MSI from winfsp.dev [6], pinned to a version, with the checksum
   verified in the workflow. The build itself should not need the driver if
   delay-loading and the binding's bundled import library are used; the
   mount smoke test does.
2. Un-skip `cargo test` on Windows for the platform-neutral test suite
   (crypto, `EncryptedFs`), keeping keyring tests skipped as they are on
   other platforms. The dummy backend hid Windows-only compile errors in
   shared code; real tests will find them.
3. Add a Windows mount smoke test behind an explicit opt-in (env var or
   ignored test), because mounting in CI needs the driver installed and a
   free drive letter. It should: create a vault in a temp dir, mount to a
   temp directory (not a drive letter, to avoid collisions), write/read/
   rename/delete a file through normal `std::fs`, unmount, remount, verify
   contents. If the hosted runner cannot load the driver, this test runs
   locally only and the PR must say so with evidence, not claim CI coverage
   it does not have.
4. Release packaging: Windows zip with `rencfs.exe`, license notices
   including the WinFsp notice, and a README section stating the WinFsp
   prerequisite and version. Do not bundle a modified WinFsp; bundling the
   unmodified installer is allowed by the exception but linking to the
   official download is simpler and keeps the driver current.

## Manual smoke-test checklist (Windows host, WinFsp installed)

- [ ] `rencfs --help` works with WinFsp **not** installed (delay-load proof).
- [ ] Mount to a directory and to a drive letter; both appear in Explorer.
- [ ] Create, edit, rename, delete files and nested directories in Explorer
      and from PowerShell (`New-Item`, `Set-Content`, `Rename-Item`,
      `Remove-Item`).
- [ ] Copy a large file (≥ 1 GB) in and out; SHA-256 matches; cancel a copy
      mid-way and confirm the vault still mounts and the partial file state
      is sane.
- [ ] Case: create `Notes.txt`, confirm `notes.txt` cannot be created and
      opening `NOTES.TXT` opens the same file.
- [ ] Reserved names (`CON`, `aux.txt`, trailing dot/space) are rejected
      with a clear error, not a crash.
- [ ] Delete a file while it is open in an editor; behaviour matches NTFS
      (sharing violation or delete-on-close), and no data loss on remount.
- [ ] Rename over an existing file from Explorer (replace prompt) and from
      PowerShell without `-Force` (must fail).
- [ ] Read-only mount: writes fail cleanly in Explorer and PowerShell.
- [ ] Second local user account cannot read the mounted vault by default;
      can with `allow_other` if that mapping is implemented.
- [ ] Unmount via Ctrl+C and via closing the console; remount and verify.
      Kill the process (`taskkill /F`) mid-write; remount and verify the
      vault opens (WAL recovery) and previously closed files are intact.
- [ ] Vault created on Linux opens on Windows and vice versa, including
      files with non-ASCII names.
- [ ] Wrong password fails before mounting, with no drive letter left behind.

## Acceptance criteria for the first implementation PR

1. `src/mount/windows.rs` implements the mapping table above; no changes to
   crypto, on-disk format, or `EncryptedFs` semantics. Any `EncryptedFs`
   change is justified separately in the PR description.
2. Licensing section above is satisfied: binding license recorded, WinFsp
   notice present in distribution files, delay-load verified.
3. Case, delete, rename and name-validation behaviours match this document,
   with unit tests for path splitting, name validation, error mapping and
   timestamp conversion that run on any platform.
4. Windows CI builds and runs the platform-neutral tests; mount smoke test
   result (CI or local) is reported honestly with the WinFsp version used.
5. README states: Windows is supported with WinFsp prerequisite, the v1
   metadata limitations (ACLs, ADS, symlinks, case behaviour), and that
   `allow_root`/`allow_other` semantics differ from Linux.
6. No `unwrap()`/`expect()` on OS-supplied input in callbacks; no host paths
   or secrets in logs at default level.

## Open questions for the maintainer

1. Binding choice: `winfsp` (LGPL-3.0) vs `winfsp_wrs` (license to verify)
   vs hand-rolled FFI over the C API. This decides binary-distribution
   obligations, so it should be an explicit maintainer decision.
2. Case behaviour Option A vs B, given existing Linux vaults may contain
   case-colliding names.
3. Should `allow_other` exist on Windows at all, or should the Windows
   backend always be single-user and reject the flag?
4. Drive-letter-first or directory-first in docs and examples?
5. Is a Windows service mode (mount at logon, password from Credential
   Manager via the existing `keyring` dependency) in scope for v1, or
   strictly a foreground console mount like Linux?
6. Minimum Windows version to support (WinFsp 2.x supports Windows 7+;
   rencfs may reasonably require Windows 10+).

## Sources

[1] WinFsp source and licensing summary: https://winfsp.dev/src/
[2] WinFsp License.txt (GPLv3 + FLOSS exception):
    https://github.com/winfsp/winfsp/blob/master/License.txt
[3] WinFsp commercial license: https://winfsp.dev/com/
[4] winfsp-rs (Rust bindings), delay-loading requirement and LGPL-3.0
    license: https://github.com/SnowflakePowered/winfsp-rs
[5] WinFsp tutorial, minimum callbacks and interface shape:
    https://github.com/winfsp/winfsp/wiki/WinFsp-Tutorial
[6] WinFsp downloads: https://winfsp.dev/rel/
[7] WinFsp documentation index: https://winfsp.dev/doc/
[8] winfsp_wrs API reference (FileSystemInterface):
    https://docs.rs/winfsp_wrs/latest/winfsp_wrs/trait.FileSystemInterface.html
