# Windows Support — Implementation Research (grounded in current `main`)

**Status:** research only — no Windows runtime validation is claimed in this document.
**Grounded against:** `main` @ `11d87ca` (readings from `src/mount.rs`, `src/mount/linux.rs`,
`src/encryptedfs.rs`, `Cargo.toml`).
**Scope:** this complements — does not replace — the parallel efforts on #3, #5 and #14.
Where those propose *what* to build, this document maps *exactly where it plugs into the
current code*, *which dependencies block it*, and *what "done" must mean* for the first
truthful implementation PR.

---

## 1. Current architecture — where Windows plugs in

Platform dispatch already exists and is trait-based (`src/mount.rs`):

```text
create_mount_point(...)  →  MountPointImpl (cfg arm)
MountPoint::mount()      →  MountHandle { inner: MountHandleInnerImpl }
MountHandleInner         →  Future<Output = io::Result<()>> + unmount()
```

| cfg arm | module | today |
|---|---|---|
| `#[cfg(target_os = "linux")]` | `src/mount/linux.rs` (1460 lines) | real FUSE3 impl (`EncryptedFsFuse3`) |
| `#[cfg(not(target_os = "linux"))]` | `src/mount/dummy.rs` | stub (what Windows gets today) |

**Windows is therefore a third cfg arm**, not a rewrite:

```rust
#[cfg(target_os = "windows")]
mod windows;                 // new: MountPointImpl / MountHandleInnerImpl
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod dummy;
```

`create_mount_point()`, the `MountPoint` trait, `MountHandle`, and the
`PasswordProvider`/`Cipher` wiring stay untouched — the public API does not change.

### 1.1 What the Linux impl actually gives us

`EncryptedFsFuse3` implements `fuse3::raw::prelude::Filesystem` with these async entry
points (all delegating to `Arc<EncryptedFs>`):

`init, destroy, lookup, forget, getattr, setattr, mknod, mkdir, unlink, rmdir, rename,
open, read, write, statfs, release, flush, opendir, readdir, releasedir, access, create,
readdirplus, copy_file_range`

Supporting pieces that any port must re-express:

- **File handle model:** `open()` returns `ReplyOpen { fh }` where `fh` comes from
  `EncryptedFs::open(inode, read, write)` — a repository-level handle, not an OS fd.
  `read`/`write`/`release`/`flush` all key off `fh`. WinFsp's `HandleContext` maps 1:1.
- **Permission check:** `check_access(attr.uid, attr.gid, attr.perm, req.uid, req.gid, mask)`
  plus `get_groups(pid)` (reads supplementary groups via Linux `/proc`). Windows needs a
  SID-based equivalent (§5).
- **Flag decoding:** `open()` decodes `O_ACCMODE`, `O_TRUNC`, `FMODE_EXEC` from raw
  Linux flags. WinFsp supplies `DesiredAccess / ShareAccess / CreateDisposition /
  CreateOptions` instead — a translation table is required (§4).
- **`FileAttr`** (`src/encryptedfs.rs:63`): `ino, size, blocks, atime, mtime, ctime,
  crtime ("macOS only" today), kind, perm, nlink, uid, gid`. Windows has first-class
  creation time — the existing `crtime` slot is the natural home (§6).

### 1.2 The one Linux-only utility to replace

`mount::umount()` shells out to the `umount` binary (normal → `-f` → `-l` fallbacks).
The Windows arm must instead unmount through the WinFsp API/`winfsp-x64.exe -u` and
surface "WinFsp not installed" cleanly. This is the only process-level Linux-ism in
the public surface.

---

## 2. Backend choice

| candidate | model | fit for rencfs | verdict |
|---|---|---|---|
| **WinFsp** | user-mode FS via installed kernel filter (winfsp-x64.dll) | closest to FUSE semantics; stable C API; directory *or* drive-letter mount | **recommended** |
| Dokan (dokan2) | user-mode via own driver | workable, but two drivers in the wild and a second install dependency | fallback |
| Projected File System (ProjFS) | cloud-style placeholder API | mismatch: expects hydration callbacks, not a POSIX-like FS | reject |
| Native NTFS minifilter | kernel | out of scope for this project (review burden, signing) | reject |

Recommended shape: **WinFsp, dynamically loaded** (`delay-load` + runtime probe), so the
binary still runs on machines without WinFsp and prints an actionable install hint —
mirroring how FUSE errors surface on Linux today.

---

## 3. License checkpoint (must clear before the first implementation PR)

- rencfs is `MIT OR Apache-2.0` (`Cargo.toml`).
- WinFsp ships under **GPL-3.0 with a linking exception**; Dokan under **LGPL**.
  Both are usable *in some configurations* by permissive projects, but the exact
  combination (dynamic loading, attribution file, what the exception permits for a
  permissive-licensed binary) needs an explicit maintainer sign-off — this is a
  **checkpoint, not an assumption**. Deliverable of M0: a short `NOTICE` draft + the
  chosen loading strategy recorded in the PR that introduces the dependency.
- No copyleft code is to be vendored into this repository under any circumstance.

---

## 4. Callback mapping — WinFsp ↔ `EncryptedFsFuse3`

| WinFsp (winfsp.h) | current FUSE entry point | notes / gaps |
|---|---|---|
| `Create` (file/dir, `CreateDisposition`, `CreateOptions`) | `create`, `mknod`, `mkdir`, `open` | translate `FILE_CREATE/OPEN_IF/OPEN` → `O_CREAT`-equivalent; `O_TRUNC` ← `FILE_OVERWRITE[_IF]`; `FMODE_EXEC` has no direct WinFsp input — drop |
| `Close` + `Cleanup` | `release` (+ `flush` at write-back) | `fh` ↔ `HandleContext` 1:1; `flush` maps to `FspFileSystemSetFlush` semantics |
| `Read` / `Write` | `read` / `write` | offsets are 64-bit both sides; short-read EOF rules match |
| `GetFileInformation` | `getattr` | map `FileAttr` → `FSP_FSCTL_FILE_INFO` (§6) |
| `SetBasicInformation` / `SetFileSize` | `setattr` | `atime/mtime` settable; `uid/gid/perm` have no direct WinFsp setter (§6) |
| `Rename` | `rename` | WinFsp `ReplaceIfExists` ↔ FUSE `RENAME_NOREPLACE`-style flag — verify `EncryptedFs::rename` overwrite semantics during M1 |
| `Flush` | `flush` | |
| `GetDirectoryInformation` / `GetDirectoryEntries` | `opendir` + `readdir` (+ `readdirplus`) | name-exact lookup must go through `lookup` (encrypted names, §7) |
| `GetSecurity` / `SetSecurity` (optional) | none | ACLs = milestone 3, behind `allow_root`-style flags |
| `CanDelete` / `DeleteFile` | `unlink` / `rmdir` | directory-delete ordering (children first) must follow WinFsp's `CanDelete` contract |
| `GetVolumeInformation`, `GetDiskFreeSpace` | `statfs` | `statfs` blocks/bsize → `GetDiskFreeSpace` |
| `CopyChunk`/`CopyFile` | `copy_file_range` | fall back to read+write if unimplemented in M1 |
| (none) | `access` | WinFsp has no `access()` — fold into `Create`/`GetFileInformation` |
| (none) | `forget` | node lifecycle owned by WinFsp (`FileNode` ↔ our `ino`) |
| `GetDirInfoByName` | `lookup` from readdir | optional optimization, M2 |

`get_groups(pid)` / `check_access(uid, gid, perm, …)` have **no Linux equivalent on
Windows**: M1 uses a single-user model (the mounting user = owner, everyone else
denied unless ACL milestone lands), documented honestly in the README section.

---

## 5. Dependency porting matrix (from current `Cargo.toml`)

| crate | Windows status | action |
|---|---|---|
| `fuse3` | Unix-only | move to `[target.'cfg(unix)'.dependencies]` |
| `libc` | partial (constants used in `open()` etc.) | cfg-gate the Linux flag decoding; use `windows-sys` for Win32 constants |
| `winfsp` bindings | — | new, target-gated dependency (M1), loaded dynamically |
| `ring`, `blake3`, `argon2`, `rand*`, `subtle`, `hex` | pure-Rust / cross-compiles | none |
| `tokio` (full), `futures-util`, `async-trait`, `bytes` | supported | none |
| `keyring` | supported (Credential Manager) | verify feature flag in M0 |
| `clap`, `thiserror`, `anyhow`, `serde`, `bincode`, `base64` | supported | none |
| `rpassword`, `ctrlc` | supported (console) | none |
| `okaywal`, `atomic-write-file`, `tempfile`, `retainer`, `lru`, `bon`, `strum` | pure Rust (expected) | verify with `cargo check` in M0 |
| `shush-rs`, `num-format`, `tracing*` | expected OK | verify in M0 |
| `criterion` (dev) | supported | none |

`Cargo.toml` uses `cargo-features = ["profile-rustflags"]` (nightly-leaning) — the
Windows CI job must pin the same toolchain as `rust-toolchain.toml`.

---

## 6. Metadata mapping (first milestone, honest subset)

| `FileAttr` field | Windows target | honesty note |
|---|---|---|
| `ino` | WinFsp `FileNode` (u64) | keep ino allocation exactly as `EncryptedFs` does |
| `size`, `blocks` | `EndOfFile`, `AllocationSize` (round up to 512) | |
| `atime/mtime/ctime` | `LastAccessTime/LastWriteTime/ChangeTime` | |
| `crtime` (today "macOS only") | `CreationTime` | first OS that uses it natively |
| `kind` | `FileAttributes` + `Directory` bit | symlink/hardlink kinds don't exist in `EncryptedFs` today (§7) |
| `perm` (unix mode) | `Readonly` bit from `0200`-subset; rest reserved | full ACLs = M3; do **not** pretend unix modes survive |
| `nlink` | reported as-is | Windows doesn't use it for deletion; keep truthful |
| `uid/gid` | owner = mounting user's SID (M1) | no `get_groups` equivalent — single-user model |

---

## 7. Semantics that must be *documented as differences*, not silently broken

1. **Case sensitivity:** encrypted filenames (`encrypt_file_name`/`hash_file_name`)
   are opaque ciphertext — Windows' default case-*insensitive* lookups must be
   normalized **before** decryption (exact-match after decrypt; decide and document
   one policy in M1, add a test).
2. **No symlinks / no hardlink creation** exist in `EncryptedFs` on Linux either —
   parity means: same absence, reported honestly (`GetFileInformation` nlink=1 for files).
3. **No byte-range locks** in the FUSE impl → M1 reports no locking support; don't
   advertise `Lock` handling.
4. **`copy_file_range`** may fall back to buffered copy; performance note only.
5. **Read-only mounts:** `read_only` flag → WinFsp volume flags + `Create` rejection.
6. **`allow_root` / `allow_other`** are FUSE concepts → replaced by the single-user
   model + optional ACL milestone; CLI flags must be cfg-gated (they already are in
   `main.rs`).

---

## 8. Build & CI shape (proposed, not yet green — honest)

Phased so CI never lies:

- **M0 — portability audit:** `cargo check --target x86_64-pc-windows-msvc` with
  `fuse3` cfg-gated out; record which of §5's "verify" crates fail. Deliverable: a
  checklist issue with actual compiler output (no claims before it runs).
- **M1 — mount skeleton:** `src/mount/windows.rs` with `Create/Close/Read/Write/
  GetFileInformation` only, dynamic WinFsp load, `cargo check` in
  `.github/workflows/windows.yml` (`windows-latest`, same pinned toolchain).
- **Smoke-test checklist (manual, M1 exit):** install WinFsp → mount → create/write/
  read/back → rename → delete → unmount → kill-process cleanup; run on a real Windows
  host with `cargo test` for the platform-neutral crates.
- **Linux CI stays green and untouched** — every new `cfg` arm must compile to the
  same behavior on `cfg(linux)`.

Suggested workflow skeleton (M1):

```yaml
jobs:
  windows-check:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable   # must match rust-toolchain.toml
      - run: cargo check --target x86_64-pc-windows-msvc
```

---

## 9. Milestones & acceptance criteria for the *first truthful implementation PR*

| milestone | exit criteria |
|---|---|
| **M0** audit | `cargo check` output posted; dep matrix §5 resolved with facts; license checkpoint §3 signed off |
| **M1** skeleton | mounts with WinFsp installed; CRUD through §4's core rows; single-user model documented; unmount + missing-DLL error paths tested; Linux CI unchanged |
| **M2** parity | rename edge cases, `readdir` paging, `statfs`, read-only flag, case-policy test (§7.1) |
| **M3** polish | optional ACLs, `copy_file_range` fast path, perf pass, docs/website update |

**Definition of done for M1 PR (all required):**
1. `cargo check` green on Windows *and* Linux CI;
2. smoke checklist filled with real results (no "should work");
3. README gains a "Windows (experimental)" section listing §7 differences verbatim;
4. no vendored copyleft code; license notice from §3 included;
5. existing Linux tests pass unmodified.

---

## 10. Relationship to open PRs

- **#3** (QuarkAssistant): high-level research — overlaps §2/§3; this document goes
  deeper on code-level mapping (§1, §4) and dependency facts (§5).
- **#5** (`WINDOWS_SUPPORT_RESEARCH.md`, 261 lines): general research; complementary.
- **#14** (WinFsp backend, ~1100 lines): actual implementation — the strongest
  candidate to *merge*; §4/§6/§7 are written as a **review checklist** an
  implementation like #14 can be verified against.

If any implementation PR merges first, this document's remaining value = the review
checklist + the M0 audit procedure. That is intentional: the goal is a working Windows
mount for rencfs, not a third parallel implementation.

---
*Authored for the Opire bounty "research implementation for Windows" (#3).*
