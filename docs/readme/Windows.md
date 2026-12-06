# Windows Support: Implementation Research

> [!IMPORTANT]
> **Status: research only.** rencfs does **not** mount on Windows today. On `main`, mounting is implemented only for Linux, via the [`fuse3`](https://crates.io/crates/fuse3) crate in `src/mount/linux.rs`. Every other OS falls through to `src/mount/dummy.rs`.
>
> This page proposes a native Windows implementation path. Nothing here has been built or run on a Windows host. Statements about third-party projects (WinFsp, Dokan, `winfsp-rs`) come from their public documentation. Re-verify them before implementation starts. Items marked **☐ verify** are open questions that the first implementation PR must resolve.

## Contents

- [Goals and non-goals](#goals-and-non-goals)
- [Where we are today](#where-we-are-today)
- [Backend choice](#backend-choice)
- [Licensing and attribution checkpoint](#licensing-and-attribution-checkpoint)
- [Dependency and build shape](#dependency-and-build-shape)
- [Proposed architecture: `src/mount/windows.rs`](#proposed-architecture-srcmountwindowsrs)
- [Operation mapping](#operation-mapping)
- [Metadata decisions and unsupported features](#metadata-translation)
- [Build and CI plan](#build-and-portability-work-in-the-core)
- [Manual smoke test](#smoke-test-checklist)
- [Acceptance criteria](#acceptance-criteria)
- [Open questions](#open-questions-for-maintainers)
- [References](#references)

---

## Goals and non-goals

**Goals for the first milestone**

- Mount an existing or new rencfs data directory as a Windows drive letter (for example `R:`) or as a directory mount point.
- Support everyday file operations from Explorer, PowerShell and `cmd.exe`:
  - create, open, read, write, truncate, rename, delete
  - list directories
  - make and remove directories
- Reuse `EncryptedFs` unchanged as the single source of truth for encryption, metadata and on-disk layout. A data directory written on Linux should be readable on Windows and the reverse. This needs to be verified, not assumed.
- Keep the Linux build, its dependencies and its behaviour unaffected.

**Non-goals for the first milestone**

- NTFS feature parity, such as ACLs, alternate data streams and reparse points. See [unsupported features](#unsupported-ntfs-features).
- A Windows installer, MSI, or bundling of a filesystem driver.
- Running as a Windows service.
- macOS support. It is a separate effort, but it uses the same `cfg` slot pattern.

---

## Where we are today

Facts verified on `main` (rencfs `0.13.78`, license `MIT OR Apache-2.0`):

| Area | Current state |
|---|---|
| Mount dependency | `[target.'cfg(target_os = "linux")'.dependencies]` contains `fuse3 = { version = "0.8.1", features = ["tokio-runtime", "unprivileged"] }` |
| Mount abstraction | `src/mount.rs` defines `trait MountPoint` (`new(...)`, `async fn mount(self) -> FsResult<MountHandle>`) and `struct MountHandle` wrapping `MountHandleInnerImpl`. `MountHandle` has `umount()` and also implements `Future<Output = io::Result<()>>`. |
| Per-OS selection | `#[cfg(target_os = "linux")] mod linux;` and `#[cfg(not(target_os = "linux"))] mod dummy;` Each exports `MountPointImpl` and `MountHandleInnerImpl`. |
| Core layer | `EncryptedFs` in `src/encryptedfs.rs`, async, inode- and handle-based |
| Windows docs / code | None. There is no `docs/readme/Windows.md` and no `src/mount/windows.rs`. |
| Windows compilation of the non-mount crate code | **Unknown. ☐ verify.** This has not been checked with `cargo check --target x86_64-pc-windows-msvc`. |

The public async methods of `EncryptedFs` that the Windows adapter can build on are:

| Group | Methods |
|---|---|
| Lifecycle and keys | `new`, `passwd` |
| Lookup and metadata | `find_by_name`, `get_attr`, `set_attr` |
| File handles | `create`, `open`, `release`, `flush`, `is_read_handle`, `is_write_handle` |
| File data | `read`, `write`, `set_len`, `copy_file_range` |
| Directories | `read_dir`, `read_dir_plus`, `remove_dir` |
| Namespace | `remove_file`, `rename` |
| Convenience / non-FS helpers | `create_read`, `create_read_seek`, `create_write`, `create_write_seek`, `write_all_bytes_to_fs`, `write_all_string_to_fs` |

> Exact signatures (argument order, attribute and handle types, error type) must be taken from `src/encryptedfs.rs` at implementation time. This note refers to the methods by name only.

---

## Backend choice

Windows has no FUSE kernel interface. The `fuse3` crate speaks the Linux `/dev/fuse` protocol directly and cannot be reused. A user-mode filesystem on Windows needs a third-party kernel driver or a different OS facility.

### Recommendation: WinFsp via `winfsp-rs`

[WinFsp](https://winfsp.dev/) (Windows File System Proxy) is a mature, actively maintained user-mode filesystem framework. It ships a signed kernel driver and a user-mode DLL. [`winfsp-rs`](https://github.com/SnowflakePowered/winfsp-rs) (crate `winfsp`) provides safe-ish Rust bindings. It exposes a `FileSystemContext` trait whose methods correspond to WinFsp's native `FSP_FILE_SYSTEM_INTERFACE` callbacks.

Reasons:

1. **Native semantics.** WinFsp's native API models Windows concepts directly: create dispositions, cleanup vs. close, delete-on-close, security descriptors and volume parameters. Using the native API instead of WinFsp's FUSE compatibility layer avoids a second lossy translation (Windows → FUSE → rencfs).
2. **Maturity and signed driver.** The driver is signed and distributed through an installer, `winget` and Chocolatey. Users do not need test-signing mode.
3. **Maintained Rust bindings.** `winfsp-rs` supports delay-loading the WinFsp DLL. A rencfs binary can then start, detect a missing WinFsp, and print a helpful error instead of failing at process load.
4. **Path to a no-admin mount.** WinFsp mounts do not require the mounting process to be elevated once WinFsp is installed. **☐ verify** for both drive-letter and directory mount points.

### Alternatives considered

| Option | Summary | Why not first |
|---|---|---|
| **WinFsp FUSE layer** (`winfsp-x64.dll` FUSE API) | WinFsp exposes a libfuse-compatible API | rencfs does not use libfuse. `fuse3` talks to `/dev/fuse` directly, so the Linux module would not be reusable anyway. It adds a translation layer and loses Windows-specific semantics (delete-on-close, share modes). |
| **Dokan / Dokany** (`dokan-rust`) | Long-standing user-mode FS driver with Rust bindings | A viable fallback. The ecosystem is smaller and it has historically been more stability-sensitive. Its licensing differs by component (library vs. driver), which needs a separate review. Keep it as plan B if WinFsp licensing is unacceptable. |
| **Windows Projected File System (ProjFS)** | Built-in Windows feature for virtualizing a namespace backed by a provider | Designed for "hydrate on first access" scenarios such as VFS for Git. Hydrated files become real local files, which would place **plaintext** on the host disk. This is incompatible with rencfs' threat model. |
| **Cloud Files API** (cloud sync engine) | Built-in placeholders and hydration (OneDrive-style) | Same problem: hydrated content is stored as plaintext local files. It is also oriented toward sync, not a live mounted filesystem. |
| **Loopback WebDAV / SMB / NFS server** | Serve `EncryptedFs` over a network protocol and map it as a network drive | No driver install is needed. However, it brings semantic gaps (locking, rename, attributes), performance overhead and network-redirector quirks, plus a local server attack surface. Possibly useful later as a "no-install" mode. |
| **CBFS Connect** | Commercial user-mode FS SDK | Proprietary license. This is incompatible with distributing an `MIT OR Apache-2.0` project freely. |
| **WSL2 + existing Linux build** | Run rencfs inside WSL and expose it via `\\wsl$` | This works today without code changes. It is a workaround, not native support, and it should be documented as such. It needs WSL2 and its FUSE support and goes through the 9P bridge. |

---

## Licensing and attribution checkpoint

> [!WARNING]
> This is an engineering checklist, not legal advice. The maintainers must sign off before any Windows code that links WinFsp is merged.

rencfs is licensed `MIT OR Apache-2.0`. Per WinFsp's public licensing statement:

- WinFsp is licensed under **GPLv3 with a FLOSS exception**.
- The FLOSS exception allows Free/Libre and Open Source Software under listed OSI-approved licenses to use WinFsp without the combined work becoming GPLv3.
- Commercial licensing is available separately.

Checkpoint items:

| # | Item | Proposed position | Status |
|---|---|---|---|
| L1 | Are MIT and Apache-2.0 covered by the WinFsp FLOSS exception? | Read the current exception text and its license list in the WinFsp repository, and record the exact version and text reviewed in the PR. | ☐ verify |
| L2 | License of the `winfsp` / `winfsp-sys` crates (`winfsp-rs`) | Check each crate's `license` field and `LICENSE` file. The bindings may carry the same GPLv3+exception terms. | ☐ verify |
| L3 | Downstream library users | rencfs is also a library. A downstream **proprietary** crate depending on rencfs would pull in WinFsp bindings and may not qualify for the FLOSS exception. **Mitigation:** put the Windows mount behind an opt-in Cargo feature (for example `winfsp`), off by default for library consumers. Enable it in the `rencfs` binary builds. | Proposed |
| L4 | Redistribution of WinFsp binaries | Do **not** bundle the WinFsp installer, driver or DLL in rencfs releases for the first milestone. Users install WinFsp themselves. Delay-loading lets rencfs start without it and print instructions. | Proposed |
| L5 | Attribution | Add a "Third-party software" section to the README or a `NOTICE` entry. It should name WinFsp, its copyright holder and its license, and link to winfsp.dev. Document the runtime dependency in this page and in `docs/readme/Usage.md`. | Proposed |
| L6 | `cargo deny` / license tooling | If the project uses license allow-lists, add explicit, commented exceptions for the WinFsp crates. Scope them to the Windows target or feature, not globally. | ☐ verify whether tooling exists |
| L7 | Fallback | If L1–L3 cannot be resolved, evaluate Dokan (plan B) under the same checklist before writing code. | Contingency |

---

## Dependency and build shape

### `Cargo.toml`

Add a Windows-only, feature-gated dependency next to the existing Linux block. Leave the Linux block untouched.

```toml
# Existing — unchanged
[target.'cfg(target_os = "linux")'.dependencies]
fuse3 = { version = "0.8.1", features = ["tokio-runtime", "unprivileged"] }

# Proposed
[target.'cfg(target_os = "windows")'.dependencies]
winfsp = { version = "<pin after evaluation>", optional = true, features = ["delayload"] }

[target.'cfg(target_os = "windows")'.build-dependencies]
winfsp = { version = "<same pin>", optional = true, features = ["build"] }  # ☐ verify feature names

[features]
winfsp = ["dep:winfsp"]   # opt-in; see licensing item L3
```

> The crate version and feature names (`delayload`, `build`, `system`, …) must be checked against the `winfsp-rs` README and its docs.rs page at implementation time. Do not copy the placeholders above verbatim.

### `build.rs` (delay-load)

WinFsp's DLL (`winfsp-x64.dll` / `winfsp-a64.dll`) is installed under the WinFsp install directory, not on `PATH`. The recommended pattern from `winfsp-rs` is:

1. Link the import library with delay-load, using a helper provided by the crate's build feature. **☐ verify** the exact function name.
2. At runtime, before using any WinFsp API, call the crate's init function. That function locates the WinFsp install (via the registry) and loads the DLL.

Sketch:

```rust
// build.rs — only does anything on Windows with the feature enabled
fn main() {
    #[cfg(all(target_os = "windows", feature = "winfsp"))]
    {
        // ☐ verify helper name in winfsp-rs docs
        winfsp::build::winfsp_link_delayload();
    }
}
```

If rencfs already has a `build.rs`, add this as a cfg-gated block. Otherwise add a minimal one. Either way, Linux builds must not compile any of it.

### Target support

| Target | Plan |
|---|---|
| `x86_64-pc-windows-msvc` | Primary target, built and tested in CI |
| `aarch64-pc-windows-msvc` | Build-only in CI if toolchain and WinFsp support permit. **☐ verify** |
| `*-windows-gnu` | Not supported in the first milestone |

---

## Proposed architecture: `src/mount/windows.rs`

### Module selection in `src/mount.rs`

Extend the existing `cfg` pattern without changing the `MountPoint` trait or `MountHandle`:

```rust
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{MountHandleInnerImpl, MountPointImpl};

#[cfg(all(target_os = "windows", feature = "winfsp"))]
mod windows;
#[cfg(all(target_os = "windows", feature = "winfsp"))]
use windows::{MountHandleInnerImpl, MountPointImpl};

#[cfg(not(any(target_os = "linux", all(target_os = "windows", feature = "winfsp"))))]
mod dummy;
#[cfg(not(any(target_os = "linux", all(target_os = "windows", feature = "winfsp"))))]
use dummy::{MountHandleInnerImpl, MountPointImpl};
```

`windows.rs` must export the same two types that `linux.rs` and `dummy.rs` do:

- `MountPointImpl`, which implements `MountPoint`. `new(...)` takes `mountpoint`, `data_dir`, `password_provider`, `cipher`, `allow_root`, `allow_other` and `read_only`. `async fn mount(self) -> FsResult<MountHandle>` performs the mount.
- `MountHandleInnerImpl`, which provides `async fn unmount(self) -> io::Result<()>` and is pollable as a `Future<Output = io::Result<()>>`. `MountHandle` calls `self.inner.unmount()` and `self.inner.poll_unpin(cx)`.

### Layers

```
 Windows I/O manager
        │  (WinFsp kernel driver)
        ▼
 WinFsp dispatcher threads  ── synchronous callbacks
        │
        ▼
 src/mount/windows.rs
   ├─ RencfsWinFs: impl winfsp FileSystemContext
   │    ├─ path → inode resolution   (find_by_name, walk from root)
   │    ├─ FileContext { ino, is_dir, read_handle, write_handle, delete_pending, ... }
   │    ├─ attribute translation     (EncryptedFs attrs ⇄ FSP_FSCTL_FILE_INFO)
   │    └─ error translation         (FsError → NTSTATUS)
   ├─ async bridge: tokio::runtime::Handle::block_on(...)
   ├─ MountPointImpl                 (impl MountPoint)
   └─ MountHandleInnerImpl           (stop host / unmount; Future)
        │
        ▼
 EncryptedFs (unchanged)
```

### Key design points

1. **Sync ↔ async bridge.** WinFsp invokes callbacks on its own thread pool. `EncryptedFs` methods are async.
   - In `mount()`, capture `tokio::runtime::Handle::current()` and store it in the context.
   - Each callback runs `handle.block_on(efs.method(...))`. This is valid because WinFsp threads are not tokio worker threads.
   - Never call `block_on` from inside a tokio task.
   - **☐ verify** that this does not deadlock under a `current_thread` runtime. If the CLI uses a current-thread runtime, the Windows path may need a dedicated multi-thread runtime.

2. **Path-based → inode-based.** WinFsp's native API passes paths, such as `\dir\file.txt`, on open, create and rename. `EncryptedFs` is inode-based.
   - Resolve paths by splitting on `\` and calling `find_by_name(parent_ino, component)` from the root inode.
   - Once a file is opened, keep its inode in the `FileContext`, so later read/write/info calls need no path lookups.
   - An optional bounded path→inode cache can come later. It must be invalidated on `rename`, `remove_file` and `remove_dir`. The first milestone should be correct without it.

3. **Handles.**
   - `FileContext` holds the rencfs handle(s) returned by `open` / `create`.
   - `release` is called in WinFsp `close`, the final close, not in `cleanup`.
   - `is_read_handle` / `is_write_handle` can assert invariants in debug builds.

4. **Mount lifecycle.**
   - `mount()` does the following in order:
     1. Initialize WinFsp (delay-load). If WinFsp is missing, return an error that names the WinFsp install URL.
     2. Construct `EncryptedFs::new(...)` from `data_dir`, `password_provider`, `cipher` and `read_only`, as `linux.rs` does.
     3. Build volume parameters, create the WinFsp host, mount at `mountpoint` and start the dispatcher.
   - `MountHandleInnerImpl` keeps the host. `unmount()` stops and unmounts it. The `Future` resolves when the host has stopped, whether through `umount()` or an external unmount.

5. **CLI arguments without a Windows meaning.**
   - `allow_root` and `allow_other` have no direct WinFsp equivalent.
   - First milestone: accept them, log a warning if they are set, and document that they are ignored on Windows.
   - `read_only` maps to a read-only volume flag. Write-type callbacks also return `STATUS_MEDIA_WRITE_PROTECTED` defensively.

6. **Mount point forms.** Accept either a drive letter such as `R:` or a path. WinFsp requires that a directory mount point **not** already exist (it creates a reparse point). **☐ verify**, and reflect the rule in the CLI error message.

---

## Operation mapping

The callback names below follow the WinFsp native interface. The `winfsp-rs` trait uses snake_case equivalents (`get_security_by_name`, `open`, `create`, …). "→" means "implemented using".

### Volume and security

| WinFsp callback | rencfs implementation | Notes |
|---|---|---|
| `GetVolumeInfo` | Synthesized | Report the volume label (for example "rencfs"). For total/free size, report the free space of the volume holding `data_dir` (`GetDiskFreeSpaceExW`). Encryption overhead makes this approximate. |
| `SetVolumeLabel` | Not supported | `STATUS_INVALID_DEVICE_REQUEST` |
| `GetSecurityByName` | `find_by_name` walk → `get_attr` | Return the attributes plus a **fixed** security descriptor ([metadata](#metadata-translation)). If the path is missing, return `STATUS_OBJECT_NAME_NOT_FOUND`. |
| `GetSecurity` | Fixed descriptor | The same SDDL for every object |
| `SetSecurity` | No-op success or `STATUS_INVALID_DEVICE_REQUEST` | Decide based on Explorer and copy-tool behaviour. **☐ verify** which causes fewer user-visible errors. |

### Open, create, close

| WinFsp callback | rencfs implementation | Notes |
|---|---|---|
| `Create` (file) | Resolve parent → `create(parent, name, attr, read, write)` | Map the `GrantedAccess` read/write bits to rencfs read/write handle flags. If the name exists, return `STATUS_OBJECT_NAME_COLLISION`. Fill `FileInfo` from the returned attributes. |
| `Create` (directory, `FILE_DIRECTORY_FILE`) | Resolve parent → `create` with directory-kind attributes | rencfs creates directories through `create` with a directory kind. Confirm against `src/encryptedfs.rs` and the Linux `mkdir` path in `linux.rs`. |
| `Open` | Path walk → `get_attr` → `open(ino, read, write)` for files | Directories get a context with no rencfs file handle. Listing uses `read_dir`. |
| `Overwrite` (`CREATE_ALWAYS` / `TRUNCATE_EXISTING` on existing file) | `set_len(ino, 0)` (+ `set_attr` for file attributes if supplied) | |
| `Cleanup` | If the `Delete` flag is set: `remove_file(parent, name)` or `remove_dir(parent, name)`. Otherwise, apply pending timestamp updates if needed. | Windows performs delete-on-close here, **not** in `Close`. The handle stays valid until `Close`. |
| `Close` | `release(handle)` for each rencfs handle held; drop `FileContext` | |
| `CanDelete` / `SetDelete` | For directories, check emptiness via `read_dir`. Return `STATUS_DIRECTORY_NOT_EMPTY` if the directory is not empty (ignoring `.`/`..` if rencfs returns them). | The actual delete happens in `Cleanup`. |

### Data

| WinFsp callback | rencfs implementation | Notes |
|---|---|---|
| `Read` | `read(ino, offset, buf, handle)` | Return `STATUS_END_OF_FILE` when `offset >= size` and zero bytes are read |
| `Write` | `write(ino, offset, buf, handle)` | Handle `WriteToEndOfFile` (append: offset = current size via `get_attr`) and `ConstrainedIo` (paging I/O must not extend the file: clamp to the current size). |
| `Flush` | `flush(handle)` | A null file context means flush the volume: no-op success |
| `SetFileSize` | `set_len(ino, new_size)` | Ignore the `SetAllocationSize` variant, or treat it as a no-op when it is larger than the current size. rencfs does not expose allocation size. |
| `GetFileInfo` | `get_attr(ino)` → translate | |
| `SetBasicInfo` | `set_attr(ino, ...)` | Timestamps plus the read-only attribute only. See below. |

### Directories and namespace

| WinFsp callback | rencfs implementation | Notes |
|---|---|---|
| `ReadDirectory` | `read_dir_plus(ino)`, or `read_dir` + `get_attr` per entry | Use WinFsp's directory buffer helpers and honour the `Marker` (resume-after-name) argument. `read_dir_plus` avoids N extra `get_attr` calls if it returns attributes. Prefer it. Add `.`/`..` for non-root directories as Windows tools expect. |
| `Rename` | Resolve both parents → `rename(parent, name, new_parent, new_name)` | If `ReplaceIfExists` is false and the target exists, return `STATUS_OBJECT_NAME_COLLISION`. If it is true, the target is a file, and rencfs `rename` does not overwrite, remove the target first. **☐ verify** rencfs' overwrite semantics in `rename`. Renaming a directory over a non-empty directory returns `STATUS_ACCESS_DENIED`. |
| `GetStreamInfo`, `GetReparsePoint*`, `SetReparsePoint`, `DeleteReparsePoint`, `GetEa`/`SetEa`, `Control` (`DeviceIoControl`) | Not implemented | Advertise them as unsupported in the volume parameters. See below. |

`copy_file_range` has no direct WinFsp callback. Windows copies go through read and write (or the server-side `FSCTL_*` paths, which are not offered). It stays unused in the first milestone.

### Error translation

rencfs returns `FsResult<T>` with its own error type. The adapter needs one central `fn to_ntstatus(&FsError) -> NTSTATUS`. Proposed mapping by *meaning*:

| rencfs condition | NTSTATUS |
|---|---|
| Entry not found | `STATUS_OBJECT_NAME_NOT_FOUND` (leaf) / `STATUS_OBJECT_PATH_NOT_FOUND` (intermediate component) |
| Already exists | `STATUS_OBJECT_NAME_COLLISION` |
| Not empty directory on remove/rename-over | `STATUS_DIRECTORY_NOT_EMPTY` |
| Expected a directory, got a file (path component or `read_dir` target) | `STATUS_NOT_A_DIRECTORY` |
| Expected a file, got a directory (open for data with `FILE_NON_DIRECTORY_FILE`) | `STATUS_FILE_IS_A_DIRECTORY` |
| Invalid input (bad offset, bad length, malformed name) | `STATUS_INVALID_PARAMETER` |
| Name not representable (lone UTF-16 surrogate, forbidden character, too long) | `STATUS_OBJECT_NAME_INVALID` |
| Read-only mount / write attempted on read-only handle | `STATUS_MEDIA_WRITE_PROTECTED` (volume) / `STATUS_ACCESS_DENIED` (handle) |
| Unknown or already-released handle | `STATUS_INVALID_HANDLE` |
| Read at or past end of file | `STATUS_END_OF_FILE`, but only when zero bytes can be returned. A short read returns success with the shorter length. |
| Authentication tag / decryption failure (tampered or corrupt ciphertext) | `STATUS_DATA_ERROR` (preferred) or `STATUS_FILE_CORRUPT_ERROR` |
| Underlying data dir is out of space | `STATUS_DISK_FULL` |
| Allocation failure / resource exhaustion | `STATUS_INSUFFICIENT_RESOURCES` |
| Operation intentionally unsupported (ADS, EA, reparse points, `copy_file_range`-style FSCTLs) | `STATUS_INVALID_DEVICE_REQUEST` |
| Wrapped `std::io::Error` | see below |
| Anything else / internal invariant broken | `STATUS_INTERNAL_ERROR`, and log at `error!` with the full `FsError` chain |

Wrapped I/O errors from the underlying data directory need special handling, because on Windows they come from Win32 calls:

1. If `io::Error::raw_os_error()` is `Some(code)`, convert it with WinFsp's `FspNtStatusFromWin32(code)`. That gives the correct status for sharing violations, access denied on the backing store, path too long, and similar cases.
2. Otherwise, map from `io::ErrorKind`: `NotFound` → `STATUS_OBJECT_NAME_NOT_FOUND`, `PermissionDenied` → `STATUS_ACCESS_DENIED`, `AlreadyExists` → `STATUS_OBJECT_NAME_COLLISION`, `InvalidInput` → `STATUS_INVALID_PARAMETER`, `UnexpectedEof` → `STATUS_END_OF_FILE`, and everything else → `STATUS_UNEXPECTED_IO_ERROR`.

Rules for the adapter:

- **Never panic across the FFI boundary.** Wrap every callback body in `std::panic::catch_unwind`. Map a caught panic to `STATUS_INTERNAL_ERROR` and log it. An unwinding panic into WinFsp's C thread pool is undefined behaviour.
- **One mapping function, unit-tested.** Every `FsError` variant gets an explicit arm. Do not use a wildcard arm, so that adding a variant breaks the build until someone maps it.
- **Wrong password is not an NTSTATUS.** Key derivation and password verification happen before `FileSystemHost::mount`. A bad password fails the CLI with a normal error message and exit code. It never shows up as a mounted-but-broken drive.

### Async bridging

The rencfs core is async (tokio). WinFsp invokes callbacks synchronously on its own dispatcher threads. Proposed approach:

- Create one multi-threaded tokio `Runtime` in `main` and hand a `Handle` to the adapter.
- Each callback calls `handle.block_on(async { ... })`. This is safe because WinFsp threads are not tokio worker threads, so `block_on` does not nest inside a runtime.
- Set the WinFsp dispatcher thread count (`ThreadCount` in host options) explicitly. Start with the default, which is the number of processors, and note it as a tuning knob.
- Do not hold any `std::sync` lock across an `.await` inside these blocks. Use the existing rencfs internal locking as-is.

### Path and name handling

- **Encoding.** WinFsp delivers UTF-16 paths (`U16CStr`). Convert to UTF-8 with strict decoding. Ill-formed UTF-16 (unpaired surrogates) returns `STATUS_OBJECT_NAME_INVALID` and is never lossily replaced, because lossy replacement could alias two distinct names to the same encrypted entry.
- **Separators.** Split on `\`. The root is `\`. Resolve component-by-component through rencfs `find_by_name` starting at the root inode. This distinguishes `OBJECT_PATH_NOT_FOUND` (an intermediate component is missing) from `OBJECT_NAME_NOT_FOUND` (the leaf is missing).
- **Forbidden characters.** Windows never sends `< > : " / | ? *` or control characters in names, so no extra validation is needed on the inbound path. When listing a directory created on Linux, however, an entry may contain these characters, which Windows cannot address. In milestone 1, skip such entries in `read_directory` and log a `warn!` once per entry. A reversible escaping scheme is an open question (see below).
- **Case sensitivity.** rencfs names are case-sensitive. Set the volume to case-sensitive and case-preserving (`CaseSensitiveSearch = true`, `CasePreservedNames = true`). Explorer and most applications work fine with this. Making the volume case-insensitive would require a normalised index in the core and is out of scope.
- **Length.** Advertise `MaxComponentLength = 255` (UTF-16 code units). Reject longer names with `STATUS_OBJECT_NAME_INVALID`. Also check the encrypted-name length that the core produces, because base64-of-ciphertext names can exceed the backing NTFS limit before the plaintext name does. If that is the binding limit, compute and advertise the effective plaintext maximum instead.
- **Reserved device names** (`CON`, `NUL`, `COM1`, …). These only matter for the *backing* directory. Encrypted names never collide with them, so no action is needed. Note this in a code comment.
- **Unsupported features.** Do not set `NamedStreams`, `ExtendedAttributes`, or `ReparsePoints`. Requests for `name:stream` paths fail with `STATUS_OBJECT_NAME_INVALID`.

### Metadata translation

| rencfs `FileAttr` | WinFsp `FileInfo` |
|---|---|
| `kind == Directory` | `FILE_ATTRIBUTE_DIRECTORY` |
| `kind == RegularFile` | `FILE_ATTRIBUTE_ARCHIVE` (Windows convention for new files). Use `FILE_ATTRIBUTE_NORMAL` only when no other bit is set. |
| owner write bit clear in `perm` | `FILE_ATTRIBUTE_READONLY` (files only) |
| `size` | `FileSize`. `AllocationSize` = `size` rounded up to the advertised `SectorSize × SectorsPerAllocationUnit`. |
| `atime` / `mtime` / `ctime` / `crtime` | `LastAccessTime` / `LastWriteTime` / `ChangeTime` / `CreationTime` |
| `ino` | `IndexNumber` (enables stable file IDs for tools that use them) |
| `nlink` | not exposed (no hard links in milestone 1) |

Timestamps convert between `SystemTime` and FILETIME, which counts 100 ns ticks since 1601-01-01 UTC. The offset is 116 444 736 000 000 000 ticks to the Unix epoch. Put the conversion in one helper with round-trip tests, including pre-1970 values. In `set_basic_info`, a value of `0` means "do not change". Honour that, and map only the fields that are set to a rencfs `SetFileAttr`. Attribute changes other than `READONLY` are accepted and silently ignored in milestone 1, so tools that set `ARCHIVE`/`HIDDEN` do not fail.

### Security descriptors

rencfs has no ACL model. Milestone 1 returns a single fixed security descriptor for every file and directory. It is built once at mount time from SDDL:

```
O:<mounting-user-SID>G:<mounting-user-SID>D:P(A;OICI;FA;;;<mounting-user-SID>)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)
```

- This grants full access to the user who mounted, SYSTEM, and Administrators, and to nobody else. That matches the Linux default of a FUSE mount without `allow_other`.
- `get_security_by_name` and `get_security` return this descriptor.
- `set_security` returns `STATUS_SUCCESS` without changing anything. Returning an error breaks Explorer copy dialogs and `robocopy` with default flags. Log at `debug!`.
- `FILE_ATTRIBUTE_READONLY` is still enforced by WinFsp's access check against the returned attributes, so the Unix write bit keeps meaning something.

### Open, cleanup, close and delete semantics

- **File context.** The WinFsp `FileContext` holds `{ ino, fh: Option<u64>, is_dir, path_for_logging }`. `fh` is the rencfs read/write handle from `open`. Directory handles do not need an rencfs handle.
- **Create vs. open.** `create` maps to rencfs `create` (file or dir based on `FILE_DIRECTORY_FILE`) followed by `open`. `open` maps to resolve-path plus rencfs `open` with read/write flags derived from `GrantedAccess` (`FILE_READ_DATA`, `FILE_WRITE_DATA | FILE_APPEND_DATA`).
- **Overwrite** (`FILE_OVERWRITE`, `FILE_SUPERSEDE`, `CREATE_ALWAYS` on an existing file) maps to a truncate to 0 via `set_attr(size = 0)`, followed by `set_basic_info` with the supplied attributes.
- **Delete.** WinFsp uses delete-on-close. Implement `can_delete` (or `set_delete` with the newer API): return `STATUS_DIRECTORY_NOT_EMPTY` for non-empty directories, otherwise succeed. Perform the actual rencfs `remove_file`/`remove_dir` in `cleanup` when the `FspCleanupDelete` flag is set. Do not delete in `close`.
- **Cleanup vs. close.** `cleanup` runs when the last user handle closes. Flush there if `FspCleanupSetLastWriteTime` or a write happened, and apply pending timestamp updates. `close` releases the rencfs `fh` (`release`) and drops the context. Memory-mapped I/O can issue reads/writes between cleanup and close, so the `fh` must remain valid until `close`.
- **Sharing modes.** WinFsp enforces share access in the kernel driver. The adapter does nothing extra. rencfs's own concurrent-handle rules still apply, and any "already open" style error maps to `STATUS_SHARING_VIOLATION`.
- **Rename.** `rename(file_context, old, new, replace_if_exists)` resolves both parent directories and calls rencfs `rename`. If the target exists and `replace_if_exists` is false, return `STATUS_OBJECT_NAME_COLLISION`. If the target is a non-empty directory, return `STATUS_ACCESS_DENIED` (Windows semantics; NTFS behaves the same). Renames that differ only in case must work, so test them explicitly.
- **Flush.** `flush` with a file context maps to rencfs `flush(fh)`. `flush` with no context (volume flush) flushes all open handles.

### Volume information

- `VolumeLabel` defaults to `rencfs`. Add an optional `--volume-label` flag.
- `TotalSize`/`FreeSize` come from `GetDiskFreeSpaceExW` on the **data directory** each time `get_volume_info` is called. The figure is approximate because of encryption overhead. Document that it can over-report usable space by roughly the per-block tag/nonce overhead.
- `FileSystemName` is `rencfs`. Some applications check for `NTFS`, but faking it is not proposed.
- Advertise `SectorSize = 4096`, `SectorsPerAllocationUnit = 1`, `UnicodeOnDisk = true`, `PersistentAcls = false`, `PostCleanupWhenModifiedOnly = true`, `FlushAndPurgeOnCleanup = false`, and `FileInfoTimeout` of 1000 ms initially. Revisit the timeout for cache coherency if the data dir is ever shared.

### CLI and mount lifecycle

- `--mount-point` accepts a drive letter (`R:`), `*` (first free drive letter), or an empty, non-existent directory path. WinFsp creates directory mount points itself and refuses existing directories. Report this with a clear message instead of a raw NTSTATUS.
- `--umount-on-start` and other Linux-only flags are hidden on Windows via `#[cfg]` on the clap definitions. They are not accepted and ignored.
- **WinFsp presence check.** Link WinFsp with delay-loading (`winfsp::build::winfsp_link_delayload()` in `build.rs`) and call `winfsp::winfsp_init()` at startup. If the DLL is missing, print: "WinFsp is not installed. Install it from https://winfsp.dev/rel/ (version 2.0 or newer) and retry." and exit with a non-zero code.
- **Shutdown.** Install a Ctrl+C / console-close handler (`ctrlc` crate or `SetConsoleCtrlHandler`). It calls `FileSystemHost::stop()` and then `unmount()`. The process flushes all open handles and drops key material before it exits. The same path runs if the mount fails part-way.
- **Running as a service** (mount at logon, survive logoff) is out of scope for milestone 1. WinFsp's launcher (`launchctl`) integration is noted as a follow-up.

### Build and portability work in the core

Gating the mount layer is not enough on its own. These items need an audit:

- **Cargo.** Move `fuse3` (and `libc`/`nix` if used only for FUSE) under `[target.'cfg(unix)'.dependencies]`. Add `winfsp` under `[target.'cfg(windows)'.dependencies]` behind a default-on `windows-mount` feature, so the core library still builds on Windows without WinFsp for library consumers.
- **Module layout.** `mount/linux.rs` (existing FUSE code) and `mount/windows.rs` (new adapter) sit behind a common `trait MountPoint { async fn mount(..) -> FsResult<MountHandle>; }` with `#[cfg]`-selected implementations. `mount/dummy.rs` (the current non-Linux stub) stays for macOS until it has its own backend.
- **Unix-only APIs in the core.** Grep for `std::os::unix`, `libc::`, `nix::`, `PermissionsExt`, `MetadataExt`, and `uid`/`gid` usage. Replace or `#[cfg]`-gate each one. Default `uid`/`gid` to `0` on Windows; they have no meaning there.
- **Backing-store paths.** Confirm that the data-dir layout uses `Path::join` everywhere and never concatenates `/`. Also confirm that no backing filename can exceed 255 characters or use a character NTFS rejects. Base64 names must use the URL-safe alphabet or a filesystem-safe encoding, because standard base64's `/` is invalid on both OSes. Note also that NTFS is case-insensitive by default, so base64 names that differ only in case **will collide**. This is a correctness blocker. Either switch the backing name encoding to a case-insensitive-safe one (base32 or hex), or require/enable per-directory case sensitivity (`fsutil file setCaseSensitiveInfo`) on the data dir and verify it at startup. This must be resolved before milestone 1 ships.
- **Atomic replace.** Any `rename`-over-existing used for crash safety in the core must use `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` semantics. `std::fs::rename` already does this, but it fails if the destination is open. Audit for open handles on the destination.
- **Secret memory.** If the core uses `mlock`/`madvise`, the Windows equivalent is `VirtualLock`. Check whether the `secrecy`/`memsec`-style crates in use already handle this.
- **Keyring.** The `keyring` crate uses Windows Credential Manager on Windows. Verify that the service/user naming the core uses is valid there.
- **Toolchain.** `winfsp-sys` uses bindgen, so the build needs LLVM/`libclang` and the WinFsp SDK headers (the "Developer" feature of the WinFsp installer). Document this in `README.md` under a "Building on Windows" section.

### CI

- Add a `windows-latest` job to the existing workflow. It installs LLVM (preinstalled on the runner image; verify) and WinFsp with developer files: `choco install winfsp -y`, or download the MSI and run `msiexec /i winfsp.msi /qn INSTALLLEVEL=1000`.
- Job steps: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, then the mounted integration test below.
- Keep the Linux job unchanged. Add `cargo check --target x86_64-pc-windows-msvc` to the Linux job only if cross-checking proves reliable. Otherwise rely on the native Windows job.

### Testing strategy

1. **Unit tests (no mount):** `to_ntstatus` exhaustiveness and values, the UTF-16 ↔ UTF-8 path splitter (including invalid surrogates, trailing `\`, root), FILETIME conversion round-trips, access-mask → open-flag derivation, and the SDDL construction.
2. **Mounted integration test (CI, Windows only):** a Rust test that mounts to `*` or a temp directory mount point using a temp data dir and a fixed test password, then uses `std::fs` from the test process to run the smoke-test operations below. It asserts on results and unmounts in a guard's `Drop`.
3. **WinFsp test suite (manual, then CI if stable):** run `winfsp-tests-x64.exe` against the mount with unsupported features excluded (`-reparse* -stream* -ea* +*`). Record known failures in a checklist file in the repo so regressions are visible.
4. **Cross-OS data compatibility:** create a data dir on Linux with a small tree (nested dirs, a multi-block file, an empty file, a non-ASCII name), commit it as a test fixture, and verify on Windows that it mounts and reads byte-identically. Then do the reverse direction manually once.
5. **Not in scope for milestone 1:** Microsoft IFS Test / HLK, and performance benchmarking. A simple `robocopy` throughput note in the PR is sufficient.

### Smoke-test checklist

Run manually on a clean Windows 10 22H2 or Windows 11 machine with WinFsp ≥ 2.0. Each item is also covered by the mounted integration test where marked **(CI)**.

**Mount lifecycle**
- [ ] Running without WinFsp installed prints the install message and exits non-zero (no crash, no raw DLL error).
- [ ] Mount to a drive letter (`R:`) succeeds. The drive appears in Explorer with label `rencfs`. **(CI: mount to `*`)**
- [ ] Mount to a directory mount point succeeds. An existing directory is rejected with a clear message.
- [ ] A wrong password fails before mounting, with a clear message and no drive left behind.
- [ ] Ctrl+C unmounts cleanly. The drive letter disappears and the process exits 0.
- [ ] Closing the console window unmounts cleanly. After remount, data written just before closing is present.

**Files** **(CI)**
- [ ] Create an empty file, then write, read back, and compare a 0-byte, a 1-byte, an exactly-one-block, and a multi-MiB file (random content, SHA-256 compare).
- [ ] Overwrite the middle of an existing file at an unaligned offset, and verify surrounding bytes are unchanged.
- [ ] Append to a file opened with `FILE_APPEND_DATA` only.
- [ ] Truncate (shrink) and extend a file with `SetEndOfFile`. The extended region reads as zeros.
- [ ] Reading past EOF returns 0 bytes without an error.
- [ ] Delete a file. It disappears from the listing and opening it returns "not found".
- [ ] Deleting a file that is open in another handle (without `FILE_SHARE_DELETE`) fails with a sharing violation.

**Directories** **(CI)**
- [ ] Create a nested tree `a\b\c` and list each level.
- [ ] A listing with more entries than fit in one buffer (e.g. 2 000 files) returns every entry exactly once.
- [ ] Removing a non-empty directory fails. Removing an empty one succeeds.
- [ ] Opening `a\missing\x` reports path-not-found. Opening `a\missing` reports name-not-found.

**Names** **(CI)**
- [ ] Non-ASCII names (`ñandú.txt`, `日本語`, an emoji) round-trip through create, list, and open.
- [ ] Case-only rename (`File.txt` → `file.txt`) succeeds, and the listing shows the new case.
- [ ] `File.txt` and `file.txt` can coexist (case-sensitive volume).
- [ ] A 255-character name works. A 256-character name fails with an invalid-name error.
- [ ] Opening `file.txt:stream` fails cleanly.

**Rename / move** **(CI)**
- [ ] Rename within a directory, and move across directories.
- [ ] Rename onto an existing file without replace fails. With `MOVEFILE_REPLACE_EXISTING` it succeeds and the old target content is gone.
- [ ] Moving a directory that contains open files works, and the handles stay usable.

**Metadata**
- [ ] Explorer "Properties" shows the correct size and created/modified/accessed times. **(CI: via `std::fs::metadata`)**
- [ ] Setting a modified time with `SetFileTime` persists across unmount/remount. **(CI)**
- [ ] Toggling the read-only attribute in Explorer prevents writes, and clearing it allows them again.
- [ ] Changing permissions in the Explorer Security tab does not show an error dialog (and does nothing).

**Applications**
- [ ] Copy a folder of mixed files into and out of the drive with Explorer, then compare hashes.
- [ ] `robocopy /E` into and out of the drive completes with no failed files.
- [ ] Edit and save a `.docx` in Word or LibreOffice (exercises temp-file + rename-over saves).
- [ ] Notepad opens, edits, and saves a text file.
- [ ] `git init`, `git add`, and `git commit` inside the mount succeed.
- [ ] Open a file with a memory-mapped viewer (e.g. a large image in Photos). Modify it and close. Contents stay correct after remount.

**Cross-platform**
- [ ] The Linux-created fixture data dir mounts on Windows and every file hash matches. **(CI)**
- [ ] A data dir written on Windows mounts on Linux and every file hash matches (manual, once per release).

**Robustness**
- [ ] Killing the process (`taskkill /F`) leaves no stuck drive letter. Remounting works and previously flushed data is intact.
- [ ] Corrupting one byte of a block in the data dir makes reading that file fail with a data error. Other files remain readable.

### Proposed milestones

1. **M0 – Portability groundwork (no mount):** the core builds and its tests pass on `windows-latest`. This includes the Cargo target split, `#[cfg]` audit, and backing-name case-collision fix. No WinFsp yet.
2. **M1 – Read/write mount:** everything in this document. It is done when the acceptance criteria below are met.
3. **M2 – Polish:** installer/MSI or `winget` manifest bundling the WinFsp dependency check, service/launcher mode, `--volume-label`, a reversible escaping scheme for names that Windows cannot represent, and performance tuning (`FileInfoTimeout`, thread count, read-ahead).
4. **Later / out of scope:** ACL persistence, alternate data streams, extended attributes, hard links and reparse points/symlinks, case-insensitive volumes, and a Dokany backend.

### Risks

| Risk | Impact | Mitigation |
|---|---|---|
| NTFS case-insensitivity causes encrypted backing names to collide | Silent data loss/corruption | Blocker in M0. Change the name encoding or enforce a case-sensitive data dir, and add a test that creates names differing only in case. |
| Panic or deadlock inside a callback hangs Explorer | Poor UX; process must be killed | `catch_unwind` everywhere, no locks across `.await`, and per-callback `trace!` timing logs |
| Delete-on-close / cleanup ordering bugs | Files that cannot be deleted or that reappear | Covered by dedicated checklist items and the WinFsp test suite |
| Memory-mapped writes after cleanup | Lost writes | Keep `fh` alive until `close`, and add a dedicated smoke test |
| WinFsp licensing (GPLv3 with FLOSS exception) | Distribution constraints | rencfs is Apache-2.0/MIT and links dynamically. The FLOSS exception covers this, but confirm with maintainers before shipping binaries. |
| `winfsp` crate API churn | Rework | Pin the crate version and wrap it behind the internal `MountPoint` trait |

### Open questions for maintainers

1. Which backing-name encoding fix is preferred for NTFS case-insensitivity: changing the encoding (breaks existing data dirs, needs migration) or requiring a case-sensitive data directory (no migration, extra setup step)?
2. Should the `winfsp` dependency be behind a cargo feature (default on), so library-only consumers on Windows avoid the LLVM/WinFsp SDK requirement?
3. Is skipping Windows-unrepresentable names acceptable for M1, or is an escaping scheme required from the start?
4. Is a fixed per-user security descriptor acceptable, or is there a requirement for multi-user access to a mount?
5. Should Windows support be advertised as experimental in the README until M2?

### Acceptance criteria

The Windows support work (M0 + M1) is complete when all of the following hold:

- [ ] `cargo build`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` pass on `windows-latest` in CI, and the Linux CI job is unchanged and still green.
- [ ] Linux behaviour is unchanged. No FUSE code path was modified except to move it behind `#[cfg]`, and existing Linux tests pass without edits.
- [ ] `rencfs mount` on Windows with WinFsp ≥ 2.0 mounts to a drive letter or a directory mount point and unmounts cleanly on Ctrl+C or console close.
- [ ] A missing WinFsp installation and a wrong password each produce a clear, actionable error and a non-zero exit code. Neither leaves a mounted volume behind.
- [ ] Every `FsError` variant is explicitly mapped in `to_ntstatus` (no wildcard arm), and the mapping is unit-tested.
- [ ] No callback can unwind a panic into WinFsp (`catch_unwind` on every entry point, verified by a test that injects a panic).
- [ ] The backing-store case-collision issue on NTFS is resolved, and a regression test proves that two names differing only in case remain distinct.
- [ ] Every item marked **(CI)** in the smoke-test checklist is automated in the Windows mounted integration test and passes.

## References

- **WinFsp documentation**: Used for the backend choice, the file system API surface, the operation mapping, and installation and runtime requirements. <https://winfsp.dev/doc/> (project source: <https://github.com/winfsp/winfsp>)
- **WinFsp licensing terms (GPLv3 with the FLOSS exception)**: Used for the licensing and attribution checkpoint, which covers linking, redistribution, and compatibility with rencfs's license. The terms are in `License.txt` at the root of the `winfsp/winfsp` GitHub repository.
- **`winfsp` crate (winfsp-rs)**: Used for the Rust bindings, the `FileSystemContext` trait shape, build and linking requirements (including delay-loading of the WinFsp DLL), and feature flags. <https://crates.io/crates/winfsp> and <https://docs.rs/winfsp> (source: `SnowflakePowered/winfsp-rs` on GitHub)
- **`fuse3` crate**: Used to describe the existing Linux mount path and the FUSE operations being mirrored on Windows. <https://crates.io/crates/fuse3> and <https://docs.rs/fuse3>
- **rencfs `Cargo.toml`**: Used for current dependencies, target-specific dependency sections, and features that the Windows dependency and build shape must extend. It is at the repository root of `radumarias/rencfs` on GitHub (<https://github.com/radumarias/rencfs>).
- **rencfs `src/mount`**: Used for the current mount abstraction (`linux.rs` for the `fuse3` implementation, `dummy.rs` for the non-Linux fallback) and the proposed placement of `windows.rs`. See `src/mount/` in the `radumarias/rencfs` repository.
- **rencfs `src/encryptedfs.rs`**: Used for the `EncryptedFs` API, `FsError` variants (mapped in `to_ntstatus`), metadata model, and the backing-store naming behaviour behind the NTFS case-collision issue. See `src/encryptedfs.rs` in the `radumarias/rencfs` repository.
- **rencfs `docs/readme`**: Used for the existing documentation structure and the placement and cross-linking of this research page. See `docs/readme/` in the `radumarias/rencfs` repository.
- **Microsoft documentation on delay-loaded DLLs**: Used for the plan to delay-load the WinFsp DLL so that a missing installation produces a clear runtime error instead of a loader failure. <https://learn.microsoft.com/en-us/cpp/build/reference/linker-support-for-delay-loaded-dlls> (linker option: <https://learn.microsoft.com/en-us/cpp/build/reference/delayload-delay-load-import>)
