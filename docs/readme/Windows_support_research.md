# Windows support research

> **Status: research only.** rencfs **does not mount on Windows today**. The Linux build is the only
> functional mount backend; every other platform falls back to the stub in
> [`src/mount/dummy.rs`](../../src/mount/dummy.rs), which prints a friendly message and exits.
>
> This note is a design study for a *future* native Windows backend. Nothing here has been validated on a
> Windows host. Any statement about Windows runtime behaviour is a **plan**, not a verified fact, and
> should be re-checked against the current WinFsp documentation when the implementation starts.

Related issue: [radumarias/rencfs#3](https://github.com/radumarias/rencfs/issues/3).

---

## 1. Scope

### Goals

- Identify a viable user-space backend for a native Windows mount of rencfs.
- Document the licensing/attribution consequences of that choice for an `MIT OR Apache-2.0` crate.
- Sketch the shape of `src/mount/windows.rs` on top of the existing `EncryptedFs` layer.
- Map WinFsp callbacks onto the existing `EncryptedFs` API, and be explicit about what is *not* mappable.
- Define a build/CI plan, a manual smoke test, and acceptance criteria for a truthful first
  implementation PR.

### Non-goals

- Implementing the Windows backend in this change.
- Claiming, implying, or benchmarking Windows runtime behaviour.
- Deciding the FUSE-on-macOS story (separate backend, separate research).

---

## 2. Current state in this repository

| Area | State today | Reference |
|---|---|---|
| Linux mount | FUSE3 backend, fully implemented | [`src/mount/linux.rs`](../../src/mount/linux.rs) |
| Other platforms | Stub that prints "not yet ready for this platform" | [`src/mount/dummy.rs`](../../src/mount/dummy.rs) |
| Backend selection | `#[cfg(target_os = "linux")]` vs `#[cfg(not(target_os = "linux"))]` | [`src/mount.rs`](../../src/mount.rs) |
| Platform-agnostic core | `EncryptedFs` with all crypto/IO logic, no FUSE types | [`src/encryptedfs.rs`](../../src/encryptedfs.rs) |
| FUSE dependency | `fuse3` is gated to `cfg(target_os = "linux")` only | [`Cargo.toml`](../../Cargo.toml) |
| CLI | `run.rs` is `#[cfg(target_os = "linux")]`; `main.rs` short-circuits on macOS/Windows | [`src/main.rs`](../../src/main.rs) |
| CI | Matrix already includes `windows-latest`; it builds + clippy, but **skips** `cargo test`/`cargo bench` there | [`.github/workflows/build_and_tests_reusable.yaml`](../../.github/workflows/build_and_tests_reusable.yaml) |
| Roadmap | "The plan is to implement it also on macOS and Windows" | [`README.md`](../../README.md) |

The important structural fact: **all the interesting logic already lives in `EncryptedFs`**, which is
platform-agnostic and talks in terms of `u64` inodes, `SecretString` names, `FileAttr`/`SetFileAttr`
and `FsError`. A Windows backend is therefore mostly a *translation layer* — the same job
`src/mount/linux.rs` does for FUSE — plus the platform-specific problems listed in §5 and §6.

---

## 3. Backend options considered

### 3.1 WinFsp — **recommended**

[WinFsp](https://winfsp.dev/) is the FUSE equivalent for Windows: a user-mode file system API with a
signed kernel driver that redirects a volume (or a directory reparse point) to a user-mode service.
It exposes a C callback interface (`FspFileSystem`, `FspFileSystemOperation`) that is the direct
analogue of the `fuse3::raw::Filesystem` trait used by the Linux backend.

Pros:

- Architecture maps almost 1:1 onto `src/mount/linux.rs` (`lookup`/`getattr`/`open`/`read`/`write`/...).
- Mature, widely used (rclone, rclone-based tools, `WinSCP`, backup agents, etc. use it).
- No kernel-mode code to write, sign, or debug.
- Works without a full-blown filesystem driver; mounts a volume or a directory.

Cons:

- Requires the **WinFsp driver to be installed on the host** (a separate MSI from winfsp.dev). This is
  a real end-user prerequisite and must be stated in the README, not buried.
- The C API is not Rust-idiomatic; a binding crate is needed.
- Licensing: see §4. **This is the checkpoint that must be resolved before writing code.**

### 3.2 Dokan

Dokan is the older, LGPL-licensed alternative with a very similar API. It is less actively developed and
has the same LGPLv3 licensing shape as WinFsp, so it buys nothing on the licensing front while being
the weaker of the two on maintenance and ecosystem. **Rejected** in favour of WinFsp.

### 3.3 Native WDK driver (kernel-mode)

Writing a real `FileSystem Driver` with the Windows Driver Kit. Pros: no third-party runtime
dependency, full control over NTFS semantics. Cons: requires driver signing (attestation/WHQL for
distribution), a very different programming model (IRP/MDL/cache manager), and effectively a rewrite of
the storage layer. **Rejected for the first milestone** — the effort is not proportional to the goal.

### 3.4 ProjFS (Projected File System)

A Windows cloud-files API intended for placeholder/ondemand-access providers (Azure Files sync).
It is a *projection* of a remote namespace, not a general-purpose writable filesystem, and the
provider model does not fit "encrypt a local directory in place". **Rejected.**

### 3.5 Commercial callback filesystems

Commercial SDKs exist (e.g. CallbackFS). They solve the problem but impose a per-seat/per-end-user
licence cost on a project that is deliberately free and `MIT OR Apache-2.0`. **Rejected** unless the
project later decides to fund a Windows edition separately.

### 3.6 Summary

| Option | Effort | User prerequisite | Licensing fit | Verdict |
|---|---|---|---|---|
| **WinFsp** | Medium | Install WinFsp | LGPLv3 → dynamic link (§4) | **Recommended** |
| Dokan | Medium | Install Dokan | LGPLv3 | Rejected (stale) |
| Native WDK driver | Very high | Sign/install driver | N/A | Rejected for milestone 1 |
| ProjFS | Medium | Cloud provider | N/A | Rejected (wrong model) |
| Commercial SDK | Low–medium | Licence purchase | Proprietary | Rejected (cost) |

---

## 4. Licensing and attribution checkpoint

This section is a **gate**, not a footnote. `rencfs` is published as `license = "MIT OR Apache-2.0"`
(see [`Cargo.toml`](../../Cargo.toml)), and the crates.io artefact is built from the same tree.

### 4.1 Facts to confirm before implementing

- WinFsp's own licence is **LGPL v3** (with a commercial licence sold by its authors for closed-source
  or non-LGPL-compatible redistribution). *Confirm the current licence text at
  <https://winfsp.dev/rel.html> before relying on it.*
- LGPLv3 requires that: the LGPL text and a copyright notice accompany the distribution; modifications
  to the LGPL library itself are published under the LGPL; and users retain the ability to relink the
  application against a modified version of the library (the "reverse engineering for that purpose"
  clause and the relinking requirement in §4/§5 of the licence).
- The Rust binding crate that wraps the WinFsp C API is a *separate* work with its own licence (commonly
  MIT/Apache-2.0). *Confirm the licence of the exact crate selected.*

### 4.2 The decision this note recommends

**Dynamically link the WinFsp DLL; never statically link it into the `rencfs` binary.**

Rationale:

1. The WinFsp runtime DLL is installed on the host by the WinFsp installer, together with the driver.
   Dynamically linking it keeps the LGPL obligations on *that* distribution (the WinFsp installer),
   rather than on the `rencfs` binary.
2. Statically linking an LGPL C library into a Rust binary drags the relinking/anti-tivoization
   obligations onto every artefact `rencfs` ships — including the `crates.io` tarball and the
   `MIT OR Apache-2.0` binary. That is a real, non-trivial compliance cost for a permissive project.
3. A delay-loaded DLL gives a *graceful* failure: the process starts and can print
   "WinFsp is not installed — see https://winfsp.dev" instead of dying at load time with
   `STATUS_DLL_NOT_FOUND` before `main` runs.

Consequences to accept explicitly:

- Users must install WinFsp. This is a documented prerequisite, like `fuse3` is on Linux (and is
  already a package dependency in the RPM/Arch packaging metadata).
- The `rencfs` Windows binary links (dynamically, delay-loaded) against an LGPLv3 DLL. A
  `THIRD_PARTY_NOTICES` file and a README/licence note must state this. If the maintainer considers
  this unacceptable for the `MIT OR Apache-2.0` distribution, the fallback is to **not** ship a Windows
  binary in the main artefact and instead document a source build for Windows users.

### 4.3 Questions for the maintainer (must be answered before implementation)

1. Is it acceptable for the Windows build to require WinFsp to be installed on the host?
2. Is dynamic (delay-)loading of an LGPLv3 DLL from an `MIT OR Apache-2.0` binary acceptable for this
   project, with attribution in `THIRD_PARTY_NOTICES`?
3. Should the Windows dependency be optional at the `cargo` level (a `--features windows-mount`
   feature) so that the default `cargo install rencfs` on Windows does not pull WinFsp bindings?
4. If a commercial WinFsp licence is preferred, who pays for it and how is it distributed?

---

## 5. Build and dependency shape

### 5.1 Cargo.toml

The Linux backend already isolates its dependency by target, and the same pattern applies:

```toml
[target.'cfg(target_os = "linux")'.dependencies]
fuse3 = { version = "0.8.1", features = ["tokio-runtime", "unprivileged"] }

# NEW: Windows-only, delay-loaded so that the binary starts (and can report a
# helpful error) on a host without WinFsp installed.
[target.'cfg(target_os = "windows")'.dependencies]
winfsp = { version = "...", features = ["delay-load"] }
```

Notes:

- The crate name/version above is a **placeholder**. The WinFsp Rust binding ecosystem has had more
  than one crate name over the years (`winfsp`, and higher-level wrappers). The implementer must pick
  one, verify that it targets the WinFsp API version installed on the supported Windows versions, and
  record the choice (and its licence) in this document.
- No new dependencies are added for non-Windows targets, so `cargo check`/`cargo test` on Linux and
  macOS are unaffected by the Windows work.
- The `delay-load` feature must be verified against the selected binding: the goal is that the WinFsp
  DLL is resolved on first use, not at process load.

### 5.2 Module gating

```rust
// src/mount.rs
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod dummy;
```

The `dummy` fallback currently catches *all* non-Linux platforms; it must be narrowed so that Windows
selects the real backend. `src/main.rs` and `src/run.rs` need the same treatment: `run.rs` is
`#[cfg(target_os = "linux")]` today, so the CLI plumbing has to become platform-conditional (the
`mount`/`passwd` subcommands are platform-agnostic; only the mount backend is not).

### 5.3 Packaging

- Windows binaries are ZIPs (optionally with the WinFsp redistributable *not* bundled — the user
  installs WinFsp from winfsp.dev).
- `THIRD_PARTY_NOTICES` must list the WinFsp runtime (LGPLv3) and the binding crate's licence.
- The WinFsp installer is an MSI that installs the driver; a first-run error message should link
  directly to it.

---

## 6. Proposed architecture for `src/mount/windows.rs`

### 6.1 Shape

Mirroring `src/mount/linux.rs`:

```rust
pub struct MountPointImpl {
    mountpoint: PathBuf,      // where the volume/mount point is created (e.g. "X:" or "C:\\mnt\\enc")
    data_dir: PathBuf,
    password_provider: Option<Box<dyn PasswordProvider>>,
    cipher: Cipher,
    allow_root: bool,         // FUSE-specific: ignored on Windows
    allow_other: bool,        // FUSE-specific: ignored on Windows
    read_only: bool,
}

struct EncryptedFsWinFsp {
    fs: Arc<EncryptedFs>,
    // per-volume state, e.g. volume serial number, mount root
}

pub(in crate::mount) struct MountHandleInnerImpl { /* volume handle + shutdown signal */ }
```

`MountPointImpl::mount()` follows the Linux flow: build the `EncryptedFs`, hand it to the WinFsp
filesystem struct, start the WinFsp service loop, and return a `MountHandle` whose `Future` resolves
when the volume is unmounted. `MountHandleInnerImpl::unmount()` stops the service and removes the
mount point.

### 6.2 The mount-point semantic difference (important)

On Linux, `mountpoint` is a path in a real directory tree and FUSE mounts *over* it.
On Windows, a file system is either:

- mounted on a **drive letter** (`X:`) — a full volume, or
- mounted on a **directory** — a reparse-point mount (WinFsp supports "mount point on a directory").

So the CLI flag `--mount-point` cannot be interpreted the same way on both platforms. Milestone 1
should accept **both** a drive letter and a directory path, and document the difference:

- `rencfs mount -m X: -d D:\enc` → mount a volume on `X:`.
- `rencfs mount -m C:\mnt\enc -d D:\enc` → directory mount via a reparse point.

Unmounting must correspondingly mean "unmount the volume" / "remove the reparse point", not
`umount(2)`. The existing `mount::umount()` helper shells out to the `umount` binary and is
Linux-only; a Windows equivalent (WinFsp's `FspVolumeUnmount` / `FspFilesystemRemoveMountPoint`)
is needed.

### 6.3 Sync callbacks vs async core

This is the sharpest technical edge of the whole project.

- `EncryptedFs` is `async` throughout (`tokio`).
- WinFsp invokes **synchronous C callbacks** from its own service threads, and expects the callback to
  have completed the operation (or explicitly queued it) by the time it returns.

Options, in order of preference:

1. **Dedicated worker threads + `Handle::block_on`.** Run the WinFsp service on N threads; each
   callback does `tokio::runtime::Handle::current().block_on(fs.read(...))`. Straightforward, and the
   blocking is confined to WinFsp's own threads. Caveat: `block_on` inside a tokio worker thread
   panics ("cannot block the current thread from within a runtime") if the callback is invoked on a
   tokio worker — so the WinFsp service threads must be plain (non-tokio) threads, or
   `block_in_place` must be used on a multi-thread runtime.
2. **Spawn + oneshot.** Callback spawns `tokio::task::spawn_blocking`/an async task and blocks on a
   `oneshot::Receiver` until the reply arrives. More moving parts, but avoids blocking inside a
   runtime worker and allows the WinFsp callback to be answered asynchronously (WinFsp supports
   "pending" replies via `FspFileSystemOp` with `FSP_FSCTL_TRANSACT`).
3. **Reentrancy risk.** `EncryptedFs` already serialises per-inode work with internal locks; the
   Windows backend must not hold a `std::sync::Mutex` across an `await`.

Recommendation: option 1 first (simplest, matches the Linux backend's use of the same tokio runtime),
with option 2 as the escape hatch for operations that must not block a WinFsp thread.

### 6.4 Identifier mapping

| WinFsp / NT concept | rencfs concept | Notes |
|---|---|---|
| `FileId` (64-bit) | `EncryptedFs` inode (`u64`) | rencfs inodes are 1-based; `ROOT_INODE == 1` |
| `FileIndex` | same value as `FileId` | WinFsp treats them as distinct; using one value for both is acceptable |
| `VolumeSerialNumber` | fixed constant per mount | must be stable across restarts only if apps care |
| `UserContext` / `FileContext` | rencfs file handle (`u64`) from `open()` | one rencfs handle per WinFsp open file |
| `FileName` | `SecretString` (encrypted name) | names are hashed on disk by rencfs |

A per-volume map from `FileId` → rencfs handle is needed if the WinFsp `FileContext` is a struct
pointer; the simplest design is to store the `u64` handle directly in the WinFsp context.

### 6.5 Directory iteration

`EncryptedFs::read_dir(ino)` returns a `DirectoryEntryIterator` (a `VecDeque` of
`FsResult<DirectoryEntry>`), and `read_dir_plus` returns `DirectoryEntryPlusIterator` with attributes.
WinFsp's `ReadDirectory` callback must emit entries in `.`/`..`-free form and must honour the
"resume from this context" semantics: the natural approach is to buffer the whole listing on the
first call and remember an index in the WinFsp directory context (the Linux backend does something
similar with its `offset` counter).

Two behaviours of the existing implementation are worth knowing before wiring this up:

- `read_dir` / `read_dir_plus` **update the directory's `atime` as a side effect** (`set_attr` with
  `atime = now`). On Windows this means a `ReadDirectory` can race with a concurrent `SetFileInfo`
  for the same directory; the Windows backend must tolerate that.
- The listing is materialised eagerly, so a very large directory is read into memory at once. For
  milestone 1 this matches the Linux backend's behaviour and is acceptable; it is worth noting as a
  scalability limit.

---

## 7. Operation mapping

Legend: **FUSE** is the existing Linux implementation, for reference.

| WinFsp callback | FUSE equivalent | `EncryptedFs` method | Notes |
|---|---|---|---|
| `Create` | `create` | `create(parent, name, CreateFileAttr, read, write)` → `(ino, attr)` | Creates the file *and* opens it; returns `FileId` + `FileContext` (rencfs handle). |
| `Open` | `open` | `open(ino, read, write)` → `handle` | rencfs allows many readers, one writer; `FsError::AlreadyOpenForWrite` must map to a "sharing violation" NTSTATUS. |
| `Read` | `read` | `read(ino, offset, buf, handle)` | `buf` is filled in place; the WinFsp buffer is `void*` + length, so it must be wrapped as a `&mut [u8]`. |
| `Write` | `write` | `write(ino, offset, buf, handle)` | WinFsp passes a non-const buffer; cast through a raw pointer carefully (this is the one place `unsafe` is unavoidable). |
| `Flush` | `flush` | `flush(handle)` | |
| `Close` | `release` | `release(handle)` | |
| `GetFileInfo` | `getattr` | `get_attr(ino)` | See metadata mapping §8.1. |
| `SetFileInfo` | `setattr` | `set_attr(ino, SetFileAttr)` | Split by `FileBasicInformation` (times/size) vs `FileStandardInformation` (EOF). |
| `SetBasicInfo` / `SetStandardInfo` | `setattr` | `set_attr(...)` | Times map to `atime`/`mtime`/`ctime`/`crtime`; size to `SetFileAttr::size`. |
| `ReadDirectory` | `readdir` | `read_dir(ino)` | Returns `DirectoryEntry { ino, name, kind }`. |
| `ReadDirectoryPlus` | `readdirplus` | `read_dir_plus(ino)` | Returns attributes inline. |
| `Rename` / `SetRenameInformation` | `rename` | `rename(parent, name, new_parent, new_name)` | |
| `Delete` / `SetDispositionInformation` | `unlink` | `remove_file(parent, name)` | |
| `CanDelete` | (n/a) | `len(ino)` / `read_dir(ino)` | Report "not empty" for directories so `rmdir` fails correctly. |
| `CreateDirectory` | `mkdir` | `create(parent, name, CreateFileAttr{kind: Directory}, false, false)` | |
| `RemoveDirectory` | `rmdir` | `remove_dir(parent, name)` | |
| `GetVolumeInfo` | `statfs` | *(static constants)* | Same approach as `STATFS` in `src/mount/linux.rs`: report the volume of the data dir. |
| `GetSecurityByName` / `SetSecurityByName` | `access` / `getattr` | *(not supported)* | See §8.2 — NTFS ACLs have no counterpart. |
| `GetSecurityInfo` / `SetSecurityInfo` | *(n/a)* | *(not supported)* | Same. |
| `LockFile` / `UnlockFile` | *(n/a)* | *(no counterpart)* | Needs a small in-memory byte-range lock table; see §8.2. |
| `Control` / `Cleanup` | *(n/a)* | *(no-op)* | Volume control and cleanup notifications. |
| `SetVolumeLabel` | *(n/a)* | *(not supported)* | |
| `ResolveReparsePoints` | *(n/a)* | *(not supported)* | No symlink/junction support in milestone 1. |

### 7.1 Error mapping

`EncryptedFs` reports `FsError`; Windows needs `NTSTATUS` codes. The Linux backend maps to `errno`
(`fuse3::Errno`); the Windows backend needs a separate `FsError → NTSTATUS` function. Proposed mapping:

| `FsError` | NTSTATUS |
|---|---|
| `NotFound` / `InodeNotFound` | `STATUS_OBJECT_NAME_NOT_FOUND` |
| `AlreadyExists` | `STATUS_OBJECT_NAME_COLLISION` |
| `InvalidInodeType` | `STATUS_NOT_A_DIRECTORY` / `STATUS_FILE_IS_A_DIRECTORY` (depending on the operation) |
| `NotEmpty` | `STATUS_DIRECTORY_NOT_EMPTY` |
| `InvalidFileHandle` | `STATUS_INVALID_HANDLE` |
| `InvalidInput` | `STATUS_INVALID_PARAMETER` |
| `AlreadyOpenForWrite` | `STATUS_SHARING_VIOLATION` |
| `ReadOnly` | `STATUS_ACCESS_DENIED` (or `STATUS_MEDIA_WRITE_PROTECTED`) |
| `MaxFilesizeExceeded` | `STATUS_FILE_TOO_LARGE` / `STATUS_DISK_FULL` |
| `Io` | `STATUS_IO_RECOVER_ERROR` (or the mapped NT error) |
| `Crypto` / `SerializeError` | `STATUS_DATA_ERROR` |
| `Keyring` | `STATUS_ACCESS_DENIED` |
| everything else | `STATUS_UNSUCCESSFUL` |

This mapping is a good candidate for a unit-testable, platform-independent function (see §11).

---

## 8. Windows metadata decisions and unsupported NTFS features (milestone 1)

### 8.1 Attribute mapping

`EncryptedFs::FileAttr` carries POSIX-shaped fields that have no direct NTFS counterpart:

| `FileAttr` field | Windows representation | Decision for milestone 1 |
|---|---|---|
| `ino` | `FileId` / `FileIndex` | Use directly. |
| `size` | `FileStandardInformation.EndOfFile` | Direct. |
| `blocks` | `AllocationSize` | Report rounded-up-to-cluster size; exact value not meaningful for an encrypted store. |
| `atime` | `FileBasicInformation.LastAccessTime` | Direct. |
| `mtime` | `FileBasicInformation.LastWriteTime` | Direct. |
| `ctime` | `FileBasicInformation.ChangeTime` | Direct. |
| `crtime` | `FileBasicInformation.CreationTime` | Direct (currently documented as "macOS only" — on Windows it becomes meaningful). |
| `kind` | `FileBasicInformation.FileAttributes` | `Directory` → `FILE_ATTRIBUTE_DIRECTORY`; `RegularFile` → no attribute bit. |
| `perm` | `FileBasicInformation.FileAttributes` / security descriptor | No equivalent. See below. |
| `uid` / `gid` | — | No equivalent. Report `0`. |
| `nlink` | `StandardInformation.NumberOfLinks` | Direct (2 for directories, 1 for files). |
| `blksize` | `VolumeInformation.BytesPerSector` | Report the data dir's cluster size. |

**Permissions.** rencfs stores `perm`/`uid`/`gid` in the encrypted metadata. NTFS permissions live in
*security descriptors*, which rencfs does not model. Milestone 1 decision:

- Read-only and read-write access control is delegated to the **host filesystem** (NTFS ACLs on the
  data directory) — the same trust model as on Linux, where `allow_root`/`allow_other` are FUSE
  mount options and the underlying directory permissions also apply.
- Within the mounted filesystem, `perm` is reported as a fixed synthetic value (`0o755` for
  directories, `0o644` for files) and `uid`/`gid` as `0`. This must be documented as a known
  approximation, not as an implementation of NTFS security.
- The `allow_root` / `allow_other` CLI flags have **no meaning on Windows** and must be accepted and
  ignored (with a warning), rather than silently changing behaviour.

### 8.2 Explicitly unsupported in milestone 1

These are NTFS/Windows features rencfs does not model. Each must fail **explicitly** (a
`STATUS_NOT_SUPPORTED` or a clearly documented approximation), never silently do the wrong thing:

1. **Security descriptors / ACLs** (`GetSecurityByName`, `SetSecurityByName`, `GetSecurityInfo`,
   `SetSecurityInfo`). Milestone 1: return `STATUS_NOT_SUPPORTED`; the volume inherits the host
   directory's ACLs.
2. **Alternate data streams** (`file.txt:stream`). Not modelled by rencfs. Return
   `STATUS_NOT_SUPPORTED`; do not silently write into the main stream.
3. **Reparse points**: symlinks, junctions, mount-point reparse points inside the tree. Not supported
   (the *root* mount point itself is a reparse point, which WinFsp handles for us).
4. **Hard links**. rencfs has no link count semantics beyond `nlink` bookkeeping.
5. **Sparse files, compression, and EFS attributes.** `FILE_ATTRIBUTE_SPARSE_FILE`,
   `FILE_ATTRIBUTE_COMPRESSED`, `FILE_ATTRIBUTE_ENCRYPTED` are never set.
6. **Byte-range locks** (`LockFile`/`UnlockFile`). rencfs has no lock table. Milestone 1 must still
   answer these calls, because applications rely on them: implement a minimal in-memory
   per-file byte-range lock table in the Windows backend, or return `STATUS_NOT_SUPPORTED` and
   document the risk of concurrent writers. *(Decide before the first PR; silently ignoring a lock
   request is the worst option.)*
7. **Case-insensitive lookup.** NTFS is case-insensitive by default; rencfs stores names as *hashes*
   of the exact name, so `README.md` and `readme.md` are two different files. Milestone 1 decision:
   **case-sensitive**, documented prominently as a deviation from NTFS default behaviour. Making the
   store case-insensitive would require hashing a case-folded form and storing the display form
   separately — a change to the on-disk format, out of scope here, and it would break compatibility
   with existing data directories.
8. **Reserved device names** (`CON`, `NUL`, `PRN`, `COM1`…). The WinFsp path parser and the NT path
   layer deal with these; rencfs' `validate_filename` rejects `/` and `\`, which is a good start, but
   the Windows backend must not create files with reserved names.
9. **Volume operations**: `SetVolumeLabel`, `SetVolumeInformation` — unsupported.
10. **Directory rename across volumes**, and `FileRenameInformation` with `ReplaceIfExists` semantics
    that rencfs' `rename` does not model — check `rename`'s behaviour before enabling the flag.

### 8.3 Known behavioural deviations to document

- Case sensitivity (§8.2.7).
- Synthetic permissions (§8.1).
- Windows path length limit (260 chars unless long paths are enabled) vs rencfs' own name-length limit.
- No `fsync`-equivalent durability guarantee at the Windows layer beyond what `EncryptedFs` provides
  (see the existing WAL work item in the README).

---

## 9. Build and CI plan

### 9.1 Existing CI

`.github/workflows/build_and_tests_reusable.yaml` already runs a `windows-latest` matrix entry that
does `cargo build --all-targets --all-features`, `cargo fmt --check`, `cargo check --all` and
`cargo clippy`, but **skips** `cargo test` and `cargo bench` on Windows. Today that job compiles the
`dummy` backend; after the Windows backend lands it will compile the real one.

Because the WinFsp binding is **delay-loaded**, the Windows CI job needs no WinFsp installation and no
Windows SDK for the filesystem API — it compiles against the binding's own declarations. If the
selected binding turns out to require the WinFsp import library at link time, the CI job must install
the WinFsp redistributable (or add the link path) — that is a build-plan detail to confirm when the
binding is chosen.

### 9.2 Proposed CI changes

1. Keep the existing `windows-latest` job green with the new backend compiled in.
2. Keep skipping `cargo test` on Windows for now, but add **pure-logic tests** that do not need a
   mount (e.g. `FsError → NTSTATUS` mapping, filename validation, attribute mapping) and enable them
   on Windows.
3. Add a **manual** (or opt-in, `workflow_dispatch`) job that installs WinFsp on the runner and runs
   the §10 smoke test. GitHub-hosted Windows runners run as an administrator, which is what WinFsp
   needs. This must stay opt-in at first: mounting a volume in CI is a privileged operation and a
   regression there could leave a stale mount.
4. Keep the Linux/macOS jobs unchanged: the Windows work must not alter existing behaviour.
5. Cross-compiling from Linux to Windows is out of scope (the WinFsp binding is C, so an MSVC
   toolchain is needed). The Windows backend therefore has to be developed and validated on a real
   Windows host.

---

## 10. Manual smoke test (Windows host with WinFsp installed)

Prerequisites: a Windows 10/11 x64 host, the WinFsp installer from <https://winfsp.dev/> (installed,
which also installs the driver), and a `rencfs` build from this branch.

```powershell
# 1. Create the encrypted store and mount it on drive X:
rencfs mount --mount-point X: --data-dir D:\enc --cipher ChaCha20Poly1305

# 2. Basic operations
dir X:\
type nul > X:\hello.txt          # create
echo "secret" > X:\hello.txt     # write
type X:\hello.txt                # read back
ren X:\hello.txt X:\renamed.txt  # rename
del X:\renamed.txt               # delete
mkdir X:\subdir
dir X:\subdir

# 3. Verify the store really is encrypted on disk
dir D:\enc                       # no plaintext file names visible
```

Checklist:

- [ ] The volume mounts and `dir` lists the (empty) root.
- [ ] Creating, writing, reading, appending, renaming and deleting files works.
- [ ] Directory creation, listing and removal works; removing a non-empty directory fails cleanly.
- [ ] A file larger than one chunk (multi-MB) round-trips byte-for-byte.
- [ ] The data directory on disk contains **no plaintext file names and no plaintext content**.
- [ ] The mount survives the process being restarted: unmount, re-mount with the same data dir, files
      are still there and still decrypt correctly.
- [ ] Read-only mode (`--read-only`) refuses writes with a clear error.
- [ ] Unmount (`rencfs umount`, or the Windows equivalent) releases the drive letter and the process
      exits cleanly.
- [ ] A second process opening the same data dir is rejected (the store is already locked).
- [ ] Windows Defender / a third-party scanner opening a file does not corrupt it.

---

## 11. Acceptance criteria for a truthful first implementation PR

The first Windows PR must be reviewable and honest. It should satisfy all of:

1. `cargo check` / `cargo build` pass on Linux and macOS **unchanged** (no behaviour change for
   existing users); the Windows job compiles the new backend.
2. The Windows backend is selected by `#[cfg(target_os = "windows")]` and the `dummy` fallback is
   narrowed accordingly; `main.rs`/`run.rs` reach the CLI on Windows.
3. `src/mount/windows.rs` implements at least: mount/unmount, directory listing, create/open/read/
   write/close/flush, file info get/set, rename, and delete of files and directories.
4. `FsError → NTSTATUS` mapping is implemented as a small, pure, unit-tested function.
5. The unsupported-feature list in §8.2 is either implemented or explicitly refused with
   `STATUS_NOT_SUPPORTED` — nothing is silently ignored.
6. `docs/` and `README.md` state plainly that Windows support is new/limited, list the WinFsp
   prerequisite, and describe the known deviations (case sensitivity, synthetic permissions).
7. The licence/attribution story from §4 is resolved: `THIRD_PARTY_NOTICES` updated, WinFsp's LGPLv3
   runtime documented, and the maintainer's answers to the §4.3 questions recorded.
8. The PR description says exactly what was and was not tested on a Windows host. **No claim of
   Windows support may be made without a runtime smoke test on Windows** — and if the smoke test was
   not run, the PR must say so.
9. The follow-up items (locks, case-insensitivity, ADS, CI mount job) are tracked as issues rather
   than silently deferred.

---

## 12. Open questions and risks

| # | Question / risk | Impact |
|---|---|---|
| 1 | Which WinFsp Rust binding to use, and is it maintained? | Blocks everything else. |
| 2 | Is delay-loading actually available in that binding? | Determines the graceful-failure UX. |
| 3 | Does the binding require the WinFsp import library at link time? | Affects CI and packaging. |
| 4 | Is dynamic linking of an LGPLv3 DLL acceptable to the maintainer? (§4.3) | Could change the whole approach. |
| 5 | Case-insensitive names would change the on-disk format. | Blocks Windows parity with NTFS defaults. |
| 6 | Byte-range locking semantics. | Data-corruption risk if ignored. |
| 7 | WinFsp thread model vs tokio (`block_on` inside callbacks). | Deadlock risk — the highest-risk technical item. |
| 8 | Directory mount (reparse point) vs volume-only mount in milestone 1. | Scope control. |
| 9 | Keyring integration on Windows (`keyring` crate is already a dependency). | Affects password prompts. |
| 10 | The `dummy` stub currently swallows macOS *and* Windows; narrowing it changes macOS behaviour. | Must keep macOS on the stub. |

---

## 13. References

- WinFsp: <https://winfsp.dev/> — file system provider for Windows.
- WinFsp licence: <https://winfsp.dev/rel.html>.
- Dokan: <https://dokan.dev/>.
- Windows ProjFS: <https://learn.microsoft.com/en-us/windows/win32/projfs/>
- Rust FUSE backend used today: [`fuse3`](https://crates.io/crates/fuse3) — see
  [`src/mount/linux.rs`](../../src/mount/linux.rs).
- Platform-agnostic core: [`src/encryptedfs.rs`](../../src/encryptedfs.rs).
- Related project issue: [#3 — research implementation for Windows](https://github.com/radumarias/rencfs/issues/3).
