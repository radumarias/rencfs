# Windows Support Research Note (native mount path)

> **Status: research only.** This document is intentionally *not* a claim that
> rencfs mounts on Windows today. It records the recommended architecture, the
> licensing and build decisions to verify, and the acceptance criteria for a
> truthful first implementation PR. It was written to support the Windows
> support bounty/research request (Opire listing for #3,
> "research implementation for Windows").

The current native mount backend is Linux-only (`src/mount/linux.rs`, built on
`fuser`). This note sketches the path for a Windows-native backend that reuses
the existing `EncryptedFs` layer, which is already platform-independent. The
Linux FUSE backend is a thin adapter between kernel callbacks and the
`EncryptedFs` async API; the Windows backend should follow the same shape so the
filesystem logic stays in one place.

---

## 1. Recommended backend: WinFsp

**Recommendation: use [WinFsp](https://winfsp.dev/) as the user-mode filesystem
framework for the first milestone.**

Reasons:

- It is the de-facto standard for user-mode filesystems on Windows (used by
  SSHFS-Win, rclone, WinFsp-based encryption tools, and many commercial tools).
- It has a stable, documented C API plus a maintained official .NET wrapper.
  For Rust there is an active community binding
  ([`winfsp` crate](https://crates.io/crates/winfsp)) that wraps the C API and
  exposes the callback surface we need.
- WinFsp supports **delay-loading** of its DLL (`winfsp-x64.dll`), which means
  our binary can start even when WinFsp is not installed and fail gracefully
  only when a mount is actually attempted. This keeps CI and smoke tests
  practical on machines without WinFsp.

### Alternatives considered

| Option | Notes | Verdict |
| --- | --- | --- |
| **WinFsp** | User-mode, mature, documented, delay-load friendly, permissive enough via the GPLv3 + linking permission (see §2). | **Adopt** |
| **Dokany** | Also user-mode, MIT-licensed, but less maintained, no delay-load story as clean, and historically more unstable. | Rejected for v1; keep as fallback if WinFsp licensing is unacceptable. |
| **Windows kernel driver (own Minifilter)** | Full control but enormous effort: kernel signing, crash risk, driver deployment, testing matrix. Out of scope for this project. | Rejected. |
| **SMB/SMB2 redirector (custom SMB server)** | Would avoid a filesystem driver but adds a network protocol layer and loses local-FS semantics; complexity comparable to a driver. | Rejected. |

---

## 2. WinFsp licensing checkpoint

> This is a **checkpoint, not a decision**. A maintainer with authority must
> sign off before any WinFsp-linked code lands in `main`.

Facts to verify:

- WinFsp is published under **GPLv3 with an additional permission** (a linking
  exception). The additional permission allows WinFsp to be linked
  statically or dynamically with other modules and distributed under a
  different license for the combined work, **provided** the resulting combined
  work is not itself a derivative of WinFsp's GPL-covered code in a way that
  the exception does not permit.
- WinFsp also offers a **commercial license** for vendors that want to avoid
  the GPL terms entirely.
- rencfs is licensed **`MIT OR Apache-2.0`** (see `LICENSE-MIT` and
  `LICENSE-Apache-2.0`). Linking against the `winfsp` crate (which binds the
  C API) must be reconciled with these licenses.

What must happen before the first Windows PR is merged:

1. Confirm whether the `winfsp` Rust crate itself is released under terms
   compatible with `MIT OR Apache-2.0` (it is a wrapper over the WinFsp C
   headers; its own license and provenance need review).
2. Confirm that using the WinFsp DLL under the GPLv3 + additional permission
   is acceptable for a `MIT OR Apache-2.0` project, or document that a
   commercial WinFsp license is required for redistribution.
3. Add the outcome to `docs/readme/Alternatives.md` and to the crate-level
   license metadata (`Cargo.toml`) if we ship Windows binaries that link
   WinFsp.
4. Add an `about`/`NOTICE` style attribution entry describing WinFsp's
   license, since even permissive linking exceptions typically require
   retaining the upstream copyright and license notice.

**Decision gate:** if WinFsp's terms are unacceptable, Dokany is the fallback
backend and the same architecture in §4 applies with a different callback
adapter.

---

## 3. Windows-only dependency and build shape

Proposed `Cargo.toml` shape (research sketch, not yet applied):

```toml
[target.'cfg(windows)'.dependencies]
winfsp = { version = "0.2", optional = true }   # exact version TBD

[features]
default = []
# Keep the Windows backend opt-in so non-Windows builds and
# Windows builds without WinFsp still compile and run.
mount-windows = ["dep:winfsp"]
```

Design goals:

- The `winfsp` dependency is **Windows-only** (`cfg(windows)`), so it never
  affects Linux/macOS builds.
- The backend is **optional** (feature-gated) so that `cargo build` on Windows
  still works on machines without WinFsp installed, and the CLI can print a
  clear error when a mount is attempted without the feature or without the
  runtime.
- WinFsp's DLL is **delay-loaded**. This means the mount code path loads
  `winfsp-x64.dll` at runtime on first mount. If the DLL is missing, we return
  a friendly error ("WinFsp is not installed; install it from winfsp.dev")
  instead of failing to start the process. The `winfsp` crate or a thin
  `#[link(name = "winfsp-x64", kind = "raw-dylib")]`/LoadLibrary shim can
  provide this; the exact mechanism must be validated on a real Windows host.
- Use `#[cfg(target_os = "windows")]` modules so the rest of the crate stays
  untouched on other platforms.

---

## 4. Proposed architecture: `src/mount/windows.rs`

The Linux backend (`src/mount/linux.rs`) is a thin adapter: it receives FUSE
callbacks, converts arguments to rencfs types, calls the corresponding async
`EncryptedFs` method on a runtime, and converts the result back. The Windows
backend should mirror that exactly, so no filesystem logic lives in the mount
layer.

```
src/mount/
├── mod.rs          # platform dispatch: pick linux.rs / windows.rs / dummy.rs
├── dummy.rs        # no-op mount for unsupported platforms
├── linux.rs        # FUSE (fuser) adapter  -> EncryptedFs
└── windows.rs      # NEW: WinFsp adapter   -> EncryptedFs
```

Key responsibilities of `src/mount/windows.rs`:

1. Own a `tokio` runtime (or reuse the pattern from `encryptedfs.rs`) to drive
   the async `EncryptedFs` calls, since WinFsp callbacks are synchronous.
2. Map WinFsp callback parameters (paths, buffer descriptors, file contexts,
   security descriptors) onto rencfs types.
3. Maintain a small table mapping WinFsp file contexts / file IDs to rencfs
   file handles (`fh`) so `read`/`write`/`release` calls resolve correctly.
4. Translate errors: `FsError` variants must map onto WinFsp `NTSTATUS` codes
   (`STATUS_OBJECT_NAME_NOT_FOUND`, `STATUS_ACCESS_DENIED`,
   `STATUS_END_OF_FILE`, `STATUS_OBJECT_NAME_COLLISION`, ...).
5. Register the callback vtable with WinFsp at mount time and keep the mount
   handle alive until unmount.

---

## 5. Operation mapping (WinFsp callbacks -> rencfs methods)

First milestone mapping, deliberately 1:1 with the existing `EncryptedFs`
API so the core needs no changes:

| WinFsp callback | `EncryptedFs` method | Notes |
| --- | --- | --- |
| `GetVolumeInfo` | metadata from root `get_attr(ROOT_INODE)` | Volume label, sector size, capacity placeholder. |
| `Open` / `Create` | `create` (+ `open`) | Resolve parent inode by walking the path with `find_by_name`. |
| `Close` | `release(fh)` | |
| `Read` | `read(ino, offset, buf, fh)` | |
| `Write` | `write(ino, offset, buf, fh)` | |
| `Flush` | `flush(fh)` | |
| `GetFileInfo` | `get_attr(ino)` | Convert `FileAttr` -> `BY_HANDLE_FILE_INFORMATION`-style struct. |
| `SetFileInfo` | `set_attr(ino, SetFileAttr)` | File size / times; see §6 for the subset. |
| `GetDirInfo` (enumeration) | `read_dir(ino)` / `read_dir_plus(ino)` | Feed entries to WinFsp's buffer via `DirInfo` fill callback. |
| `SetSecurity` / `GetSecurity` | no-op / synthetic | Windows ACLs not supported in v1 (see §6). |
| `Rename` | `rename(parent, name, new_parent, new_name)` | |
| `Delete` | `remove_file` / `remove_dir` | Distinguish file vs directory by type. |
| `SetBasicInfo` | `set_attr` subset | Times and size only. |
| `Overwrite` / truncation | `set_len(ino, size)` | |

Path handling: WinFsp gives backslash-separated paths relative to the mount
root. The adapter must split them and walk inode-by-inode using
`find_by_name`, because `EncryptedFs` is keyed on inodes and parent inodes,
not paths. This mirrors how a FUSE path resolver would work and keeps the
core API unchanged.

---

## 6. Windows metadata decisions and unsupported features (v1)

For the first milestone, the following are **explicitly out of scope** and
must be documented as such:

- **ACLs / security descriptors.** `EncryptedFs` has no ACL model. WinFsp will
  be configured to report a single synthetic owner and default DACL (e.g.
  "Everyone: full control" under the current user) for v1. `SetSecurity` is a
  no-op that returns success without persisting anything. This is a real
  functional limitation and must be stated in the PR description.
- **Alternate Data Streams (ADS).** Not supported. `EncryptedFs` models a
  single data stream per file.
- **Reparse points, junctions, symbolic links.** rencfs does not model
  symlinks in `FileType` (see `encryptedfs.rs`: only `Directory` and
  `RegularFile` are active). v1 must not pretend to support them.
- **Compression / encryption attributes, object IDs, hard links.** Not
  supported; `nlink` is synthesized (2 for directories, 1 for files).
- **Windows-specific times.** `FileAttr` already carries `atime/mtime/ctime/
  crtime`. Windows `FILETIME` conversion is straightforward, but note that
  `crtime` (creation) is meaningful on Windows and should be mapped from the
  stored `crtime`.
- **Case sensitivity.** `EncryptedFs` hashes filenames with a
  case-sensitive hash; Windows is case-insensitive by default. The adapter
  must pick a documented policy (recommended: treat names case-insensitively
  at the adapter layer by normalizing to lowercase before hashing/lookup, and
  refuse to create two names that differ only by case). This needs a design
  decision before implementation.

Decisions to record in the PR:

- Volume capacity values reported to WinFsp (total/free bytes) — rencfs has no
  fixed quota, so report the underlying data-dir volume's free space or a
  documented placeholder.
- Block/sector size reported to WinFsp — align with `Cipher::max_plaintext_len`
  block boundaries where relevant.

---

## 7. Build and CI plan

- **Local Windows build:** `cargo check --target x86_64-pc-windows-msvc` (and
  `-gnu` if desired) must pass on a host without WinFsp, thanks to the
  feature-gated, delay-loaded backend.
- **Feature-gated mount code:** add a CI job (e.g. a Windows runner in
  `.github/workflows/build_and_tests.yaml`) that runs:
  `cargo check --features mount-windows` and `cargo clippy --features
  mount-windows -- -D warnings`. The lint gate matters because the repo uses
  strict clippy settings (`clippy.toml`).
- **Unit tests:** pure adapter logic (path walking, inode resolution, error
  mapping, case normalization) should be unit-tested on all platforms with a
  fake WinFsp callback layer, so Windows-specific behavior is covered even on
  Linux/macOS CI.
- **No Windows runtime in CI for v1:** because WinFsp installs a kernel-mode
  driver, a real mount cannot run on ordinary hosted CI. Runtime validation is
  a manual smoke test (below).

---

## 8. Manual smoke test (Windows host with WinFsp installed)

Run on a Windows machine with WinFsp installed (installer from winfsp.dev):

```powershell
# 1. Build with the Windows backend enabled
cargo build --release --features mount-windows

# 2. Prepare a data directory
$data = "$env:TEMP\rencfs-data"
Remove-Item -Recurse -Force $data -ErrorAction SilentlyContinue

# 3. Mount (create a drive letter, e.g. R:)
.\target\release\rencfs.exe mount $data R:

# 4. Exercise basic operations
New-Item -Path "R:\hello.txt" -ItemType File -Value "Hello, world!"
Get-Content "R:\hello.txt"
New-Item -Path "R:\folder" -ItemType Directory
Move-Item "R:\hello.txt" "R:\folder\renamed.txt"
Get-ChildItem "R:\folder"
Remove-Item -Recurse -Force "R:\folder"

# 5. Unmount and confirm the data dir is encrypted at rest
.\target\release\rencfs.exe unmount R:
Get-ChildItem "$data"   # expect inodes/ contents/ security/, all encrypted
```

Success criteria for the smoke test:

- All of the above commands succeed.
- `Get-Content` returns exactly the bytes written.
- The raw `$data` tree contains only encrypted files (no plaintext names or
  contents).
- Unmounting releases the drive letter cleanly.
- Re-mounting the same `$data` with the same password restores the tree.

Also verify the "no WinFsp" path: on a Windows machine without WinFsp, the
binary must start and the mount command must print a clear, actionable error
rather than crashing.

---

## 9. Acceptance criteria for a truthful first implementation PR

A first Windows PR should be **honest about scope**. It should be merged only
if it satisfies all of:

1. **No claims of full Windows parity.** The PR description and docs must say
   "Windows mount, first milestone" and list the unsupported features from §6.
2. **Core untouched.** `EncryptedFs` has no Windows-specific changes beyond
   (if strictly necessary) the existing `#[cfg(any(target_os = "linux",
   target_os = "macos"))]` guard around uid/gid in `ensure_root_exists` —
   on Windows those fields are already 0.
3. **Builds clean everywhere.** `cargo check`/`clippy -D warnings` pass on
   Linux/macOS with default features, and on Windows with and without
   `--features mount-windows`. No new warnings.
4. **Unit tests cover the adapter.** Error mapping, path walking, and case
   normalization are tested without needing a real mount.
5. **Licensing checkpoint documented.** The outcome of §2 is recorded in the
   PR and in the docs (either "approved: WinFsp GPLv3 + additional permission
   is acceptable" or a decision to use Dokany / require commercial license).
6. **Smoke-test checklist included.** The PR includes or references §8 so the
   reviewer or a bounty claimant can validate on a real Windows host.
7. **Docs updated.** `docs/readme/Alternatives.md` and the Windows note reflect
   the implemented backend and its limitations.

If any of these cannot be met, the PR should not claim Windows support and
should instead be marked as a work-in-progress research/milestone step.
