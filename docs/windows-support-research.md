# Windows Support — Native Implementation Research Note

Status: research / design note. **rencfs does not mount on Windows today.** This document plans the
first truthful implementation step only; it does not claim runtime behavior that has not been
validated.

Issue: https://github.com/radumarias/rencfs/issues/3
License posture of the project: `MIT OR Apache-2.0` (dual-licensed, see `Cargo.toml`).

---

## 1. Recommended backend: WinFsp, consumed via its FUSE-compatible API

### Recommendation

Implement `src/mount/windows.rs` against **[WinFsp]** (Windows FSP = File System in User space),
using its **FUSE compatibility surface**, reached from Rust through thin `extern "system"` bindings
(the existing community crate `winfsp`/`winfsp-sys` family, or hand-written bindings compiled behind
a cargo feature).

WinFsp is the only backend that satisfies all four hard constraints of rencfs:

| Constraint | Why rencfs needs it | WinFsp |
| --- | --- | --- |
| User-mode only, no kernel work by us | rencfs is a pure-Rust user-space library + CLI | ✅ WinFsp owns the kernel driver, we only talk to user-mode `winfsp-x64.dll` |
| POSIX-ish op surface (getattr/create/read/write/rename/unlink/…) | The whole project already models an FS through the FUSE op set (`src/mount/linux.rs` is written against `fuse3::raw::Filesystem`) | ✅ WinFsp's FUSE layer exposes the standard FUSE ops on Windows |
| Mounts a *real* drive letter / UNC share, not a static projection | rencfs users expect mutable rw mount | ✅ Both drive letters (`Z:`) and UNC (`\\rencfs\vol`) are supported |
| Active, production-grade | Handles users' encrypted data | ✅ Shipped/stable since 2017, used by sshfs-win, rclone, Cryptomator |

### Alternatives considered (and why rejected for milestone 1)

- **Projected FS (ProjFS)** — built into Windows 10+ (`PrjFlt`), zero extra install, but its
  semantics are *provider/projection*: designed for lazy hydration of a mostly-static backing
  (VFS for Git). Mutable random-write overlay with cache invalidation on an encrypted backing store
  is squarely outside the model; it would force redesigning `EncryptedFs` interaction.
- **Dokany** — capable, but a second user/kernel stack with a smaller audit base than WinFsp and
  LGPL-complexity comparable; no benefit over WinFsp for this workload.
- **CBFS Connect / Eldos** — commercial per-license cost, incompatible with an OSS budget.
- **WSL / Cygwin loop of the existing Linux code** — not native; unacceptable UX and installation
  story for Windows users; also hides latency of cross-boundary IO.
- **Direct kernel driver development** — out of scope permanently: binary signing, WHQL, kernel
  attack surface.

### Backend layered on WinFsp FUSE vs native WinFsp API

Two viable shapes:

1. **FUSE-compat shape**: implement the same conceptual FUSE op set we already have in
   `src/mount/linux.rs`, letting WinFsp translate FUSE → NT semantics.
   - Pros: maximal symmetry with the Linux backend; easier review; the op-mapping table in §5
     applies nearly 1:1 to `EncryptedFs`.
   - Cons: a translation hop; edge semantics (permission bits) partially synthesized.
2. **Native `FSP_FILE_SYSTEM_INTERFACE` shape**: bind the full WinFsp dispatch table
   (`GetVolumeInfo`, `SetSecurityName`, `Create`, `Overwrite`, `Cleanup`, `Close`, `Read`, `Write`,
   `Flush`, `GetFileInfo`, `SetBasicInfo`, `CanDelete`, `Rename`, `GetSecurity`, …).
   - Pros: no semantic loss, direct `NTSTATUS`-quality error propagation.
   - Cons: bigger first diff; re-implements logic the FUSE layer already gives us.

**Decision for milestone 1: shape 1 (FUSE-compat).** The central risk of this project is not
translate-layer efficiency but *correct encryption round-trips and crash-consistency on a new
platform*; the FUSE shape minimizes first-diff surface and lets us validate the storage engine on
Windows before optimizing. Shape 2 remains a documented, non-goal follow-up.

---

## 2. Licensing / attribution checkpoint (⇒ must be answered before merging any code)

WinFsp itself is distributed by its author under **GPLv3 with a dedicated FLOSS linking exception**
(and separately sells commercial licenses). Because rencfs is `MIT OR Apache-2.0`:

- **Checkpoint:** confirm at integration time that the binary distribution model is *"rencfs does
  NOT ship or vendor WinFsp"*: the user installs WinFsp (winget/MSI) independently, and rencfs loads
  `winfsp-x64.dll` at runtime. Dynamic use of an independently-installed system component keeps the
  copyleft obligations on the WinFsp side and does not infect rencfs' dual license — this is the
  same posture Cryptomator/sshfs-win publish for their installers.
- Required paperwork in-tree (cheap, do it in the implementation PR):
  - `docs/winfsp-attribution.md`: version pin range, download source, license pointer,
    commercial-license notice for redistributors who *do* bundle it.
  - Runtime error text when the DLL/driver is absent: "Install WinFsp ≥2.0 (winget install
    WinFsp.WinFsp)" — with link, plus a `doctor`-style probe that reports installed version
    (`FsVersion` from the DLL API).
  - SPDX: keep the crate license unchanged; add `NOTICE`-style mention in README of optional
    dependencies with distinct licenses (WinFsp, OpenSSL-on-Windows if applicable).
- *Explicitly out of scope*: embedding any GPL source file, shipping the DLL inside our release
  archives, static linkage of GPL components. Either requires the FLOSS-exception analysis in
  writing or a WinFsp commercial license from the project.

---

## 3. Windows-only dependency and delay-load build shape

Current build reality (`Cargo.toml`):

```toml
[dependencies]
libc = "0.2.153"        # unix-only usage sites
# fuse3 (behind platform selection in code), tokio, bincode, serde, tracing …
```

Proposed shape:

```toml
[target.'cfg(windows)'.dependencies]
winfsp = { version = "<pin>", optional = true }   # FUSE-compat bindings to winfsp-x64.dll
windows-sys = { version = "0.59", features = [
    "Win32_Foundation", "Win32_Storage_FileSystem",
] }
libloading = "0.8"                                # soft-locate winfsp-x64.dll at runtime

[features]
default = []
winfsp = ["dep:winfsp"]
```

Key mechanics:

- **No hard import**: `src/mount/windows.rs` compiles only when both `cfg(windows)` and feature
  `winfsp` hold; `dllLoader` (`libloading`) locates `winfsp-x64.dll` under
  `%ProgramFiles(x86)%\WinFsp\bin` honoring WinFsp's registry hints; on miss we return
  `io::Error::NotFound` with the actionable message from §2 rather than crashing.
- **`/DELAYLOAD` variant** (optional follow-up, documented only): if we ever move to static
  import-table linkage of winfsp, add `"#pragma comment(lib, delayimp)"`-equivalent link arg via
  `.cargo/config.toml`
  `rustflags = ["-C", "link-arg=/DELAYLOAD:winfsp-x64.dll", "-C", "link-arg=delayimp.lib"]` so a
  machine without WinFsp still boots `rencfs.exe` far enough to print the install hint. The
  `libloading` path already achieves this; delayload becomes relevant only for perf of hot-path
  direct imports.
- **Linux/macOS unaffected**: `libc`/`fuse3` paths stay behind `cfg(target_os = "linux")`
  (`src/mount.rs` already isolates this: `linux` module vs `dummy` fallback). Adding a third arm
  keeps `not(any(unix, windows))` falling back to `dummy`.
- **Per-arch note**: WinFsp publishes `x64` primary; ARM64 exists — declare supported targets in the
  implementation PR as `x86_64-pc-windows-msvc` first, `aarch64-pc-windows-msvc` best-effort.

Sketch of the gating change in `src/mount.rs`:

```rust
#[cfg(all(target_os = "windows", feature = "winfsp"))]
mod windows;
#[cfg(all(target_os = "windows", feature = "winfsp"))]
use windows::{MountHandleInnerImpl, MountPointImpl};
```

(`src/mount/dummy.rs` continues covering bare-Windows builds without the feature.)

---

## 4. Proposed `src/mount/windows.rs` architecture

Layered to preserve current boundaries (diagram of module relations):

```
run.rs / main.rs (CLI)
      │ uses
      ▼
mount.rs trait MountPoint { new(); mount() -> MountHandle }   ← platform-neutral facade
      │ dispatch on cfg
      ├─► linux.rs   (fuse3::raw::Session + fusermount)        existing
      ├─► dummy.rs   (not implemented / unsupported cfg)       existing
      └─► windows.rs (new: WinFsp FUSE-compat dispatcher)      this note
                │ adapts
                ▼
         EncryptedFs (src/encryptedfs.rs)                    ← NO CHANGES REQUIRED
```

Design points, mirroring idioms already in `src/mount/linux.rs`:

1. **Same public API**: `windows::MountPointImpl: MountPoint` takes `(mountpoint, data_dir,
   password_provider, cipher, allow_root, allow_other, read_only)`. On Windows, `allow_root` is
   moot (no root concept → ignored, documented); `allow_other` maps to WinFsp "everyone access"
   permission flags; `read_only` sets `FILE_READ_ONLY_VOLUME` + rejects writes at dispatch level
   early.
2. **Async bridge**: `EncryptedFs` is async/tokio-native; WinFsp FUSE dispatch arrives on its
   worker threads. Mirror the `linux.rs` approach: dispatcher wraps `EncryptedFs` futures in
   `tokio::runtime::Handle::block_on` (handle captured at mount) — no new executor plumbing.
3. **Cryptographic DH key / master-key unlock flow** unchanged; password unlocking via
   `PasswordProvider` occurs before attaching the volume; prompt on Windows console uses the same
   `keyring`-assisted path (`src/keyring.rs`).
4. **Inode ↔ handle table**: WinFsp carries file handles/opaque contexts per open; maintain
   `DashMap<u64 /*inode*/, Arc<FileState>>` mirroring the state implied by `EncryptedFs` open/close
   pairs (`open`/`create`/`release` lifecycle from `fuse3`).
5. **Buffer alignment**: WinFsp FUSE provides buffer pointers; copy into/out of
   `Bytes`-backed buffers exactly like `ReplyData`/`ReplyWrite` flow in `linux.rs` (no unsafe
   reinterpret tricks; measure, then optimize if benchmarks demand — see §6 CI bench hook).
6. **Clean shutdown**: implement `unmount()` driving WinFsp's removal
   (`fsp_fuse_mount_exit`-equivalent) + `MountHandle` future resolving when the dispatcher thread
   exits, preserving current `ctrlc` behavior wired in `src/main.rs`/`run.rs`.
7. **Volume naming/label**: label = `rencfs (<cipher>)`; volume GUID created once and persisted in
   `data_dir` meta so remounts keep the same `\\?\Volume{…}` association.

Feature-flagged items NOT in milestone 1: caching (both Windows-cache-manager friendly flush
strategy and FUSE `keep_cache`), bulk concurrency tuning, `copy_file_range` (fall back to
sequential copy loop; `EncryptedFs::copy_file_range` remains exposed for later wiring).

---

## 5. Operation mapping — WinFsp callbacks ⇄ rencfs `EncryptedFs`

Semantics reference rows correspond to the *existing* fuse3 mapping in `src/mount/linux.rs` +
`EncryptedFs` (public ops: `lookup`, `open`, `create`, `create_file`, `create_dir`, `rename_file`,
`rename_dir`, `remove_file`, `remove_dir`, `truncate`, `open_file_with_conf`, `read`/`write` via
`crypto::read`/`crypto::write`, `entries`, `copy_file_range`, attr setters through
`SetFileAttr`/`CreateFileAttr`).

| WinFsp FUSE callback | rencfs implementation | Notes |
| --- | --- | --- |
| `init` | runtime bootstrap, advertise caps | no `posix_acl` cap advertised in M1 |
| `getattr` | `EncryptedFs::lookup(inode)` | map `FileAttr` → `stat64`-style struct; `st_uid/gid`=0, `st_mode` derived from `FileType` + ro flag |
| `setattr` (size/mode/times) | `truncate`, `SetFileAttr` fields individually | NTFS retains uid/gid=0; reject chmod-only ops with `ENOSYS` in M1 (documented) |
| `mknod` / `create` | `create_file` / `CreateFileAttr` | mode bits synthesized, see §6 metadata table |
| `mkdir` | `create_dir` | — |
| `unlink` / `rmdir` | `remove_file` / `remove_dir` | reject recursive misuse (mirror FUSE contract) |
| `rename` | `rename_file` / `rename_dir` chosen by inode type | atomicity matches existing impl |
| `opendir` + `readdir` (+ `releasedir`) | `entries(parent)` → `DirectoryEntryIterator` | stream, don't materialize (large dirs) |
| `open` / `release` | `open_file_with_conf` + drop | handle ctx alive across callbacks via §4.4 table |
| `read` | `crypto::read::StreamReader` chunked | honor `direct_io` semantics M1 |
| `write` | `crypto::write::StreamWriter` chunked | refuse when `read_only` |
| `flush` / `fsync(dir)` | `EncryptedFs::flush_data` / `flush_meta` | see existing flush pair |
| `statfs` | constant-volume statement (reuse linux STATFS constants adapted for Windows semantics) | total/free surfaced from underlying NTFS free space on data dir |
| `copy_file_range` (FUSE-capable backends only) | sequential copy fallback (§4 milestone scope) | wire direct call in later milestone |
| `destroy` | flush + unload handle tables | mirrors `linux.rs` teardown |

Failure translation: rencfs `FsError::*` → errno → WinFsp `NtStatusFromErrno` (compat layer assists);
canonical table: `ENOENT→OBJECT_PATH_NOT_FOUND`, `EACCES→ACCESS_DENIED`,
`ENOSPC→DISK_FULL`, `EINVAL→INVALID_PARAMETER`, `EPERM→ACCESS_DENIED`, generic → `IO_ERROR`.

---

## 6. Windows metadata decisions + unsupported NTFS features (milestone 1)

Truthful first cut, mirroring existing precedent that `rencfs` metadata = inode attrs only:

- Permissions: synthesized; `st_mode` exposes only `S_IFREG/S_IFDIR + 0o755|0o555(ro)`. A/D/R
  attribute bits from FILE_ATTRIBUTE set only.
- Ownership: no SID mapping; all files owned by the accessing user (WinFsp FUSE default).
- Case sensitivity: mount-case-sensitive = ON (WinFsp default FUSE posture; POSIX-like). NOT
  per-directory Windows case-insensitive toggle in M1.
- Unsupported, documented + surfaced as errors/not-implemented, per milestone gate:
  - NTFS ACL editing dialogs writing SIDs (`SetSecurity` → `ENOSYS`)
  - Hard links (`CreateHardLink`), reparse points/symlinks (`mklink` against the volume)
  - Named streams (ADS serving beyond the internal metadata we might store)
  - Sparse/OH `setSparse` directives, Encoded-IO (`setshortname`)
  - Free-form xattrs (`getxattr/setxattr/listxattr` on Windows)
- Timestamps: UTC `FILETIME`(100 ns granularity) ⇄ `Timestamp` conversions; preserve existing
  precision ceiling of `EncryptedFs` (nanosecond-internally) so no behavior change cross-platform.

Anything outside this list is **deferred**, tracked in the acceptance table of the implementation
PR — not silently dropped.

---

## 7. Build/CI plan (adds a Windows leg, keeps Linux legs intact)

`.github/workflows/build_and_tests*.yaml` extension plan:

1. New matrix leg: `os: windows-latest`, `runs-on: windows-latest`, target
   `x86_64-pc-windows-msvc`.
2. Setup steps:
   ```yaml
   - uses: actions/checkout@v4
   - name: Install WinFsp (DLL presence for compile/sign tests)
     run: choco install winfsp -y --no-progress
   - run: rustup toolchain install stable-msvc --profile minimal
   - run: cargo fmt --check
   - run: cargo clippy --all-targets -- -D warnings
   - run: cargo test --quiet     # unit/integration excluding mount-runtime suite (§8 gate)
   ```
3. Feature combination smoke matrix in CI: `{ default }` × `{ winfsp }` on Windows (compiles both
   dummy and real dispatch paths).
4. Jobs stay **install-less-capable**: absence of driver attach rights on ephemeral runners is
   expected; runtime-mount tests remain gated (below) instead of fudged.
5. Artifact hygiene: `cargo package --no-verify` dry run ensures `include` globs don't leak
   Windows binaries into published crate unexpectedly.

Reference for choco placement/version pinning: keep exact version in one PR-commented
`choco-versions.env`, bump deliberately.

---

## 8. Manual smoke test (Windows host with WinFsp installed)

Purpose: catch decode-of-config + driver handshake failures that CI cannot. Owned by whoever runs
it; outcome (pass/fail + build SHA) appended to the implementation PR as evidence quote-block.

Preconditions: Windows 10 19044+ / Server 2022 x64, admin PowerShell, WinFsp ≥ 2.0 installed
(`winget install WinFsp.WinFsp` or MSI), `rencfs` built `cargo build --release --features winfsp`,
test vectors: 1 empty file, 1 KiB, 1 MiB (zeros + random), UTF-8 long filename (unicode NFC+NFD
pair), deeply nested dirs (> 260 chars normalized path — validate long-path registry flag guidance),
a >512 random-chunk file verifying seek-position decrypt correctness mid-file.

Procedure sketch (recorded as checklist in the smoke doc):

```powershell
# 1) create fresh vault
.\target\release\rencfs.exe create --data-dir D:\enc-smoke --password-from-env RENCFS_PW --cipher AES-256-GCM
# 2) mount
.\target\release\rencfs.exe mount --data-dir D:\enc-smoke --mount Y:
# 3) exercise: write/read/hash/unmount/remount/hash
Copy-Item sample-1MiB.bin Y:\; Get-FileHash Y:\sample-1MiB.bin
fusermount-equivalent unmount (WinFsp: 'fsctl.exe downdisk' not valid; use our Ctrl-C path / 'volume unmount' via Explorer eject)
# 4) remount, re-hash, byte-compare; repeat Ctrl-C twice consecutively for mount-handle resilience
# 5) negative: remove winfsp-x64.dll from PATH-ish locations (uninstall) → assert doctor prints §2 hint, exits nonzero gracefully
```

Expected result table accompanies the checklist (`hash(before)==hash(after)`, no orphaned `Y:` on
re-list, doctor probe output quoted).

Manual smoke test is NOT automatable in GitHub-hosted runners reliably; retained as gated manual
step, consistent with project precedent (macOS metadata work was validated locally, not in CI).

---

## 9. Acceptance criteria for a truthful first implementation PR

A first Windows PR will be considered ready when **all** hold:

1. Compiles clean (`cargo fmt`/`clippy -D warnings`) for `x86_64-pc-windows-msvc` with both
   feature sets {default, winfsp}; existing Unix tests stay green (regression watch on shared code,
   especially `encryptedfs.rs`, `crypto/*`).
2. All new behaviors surfaced through public `io::Error`s, no panics reachable on FUSE callbacks
   (audit under `.unwrap::<=0` count in new module).
3. `docs/winfsp-attribution.md` + install/doctor messaging from §2 committed; **no WinFsp source or
   binary vendored** anywhere in repo.
4. Metadata unsupported-feature list (§6) exactly implemented — devs can't hit silent divergence.
5. `README.md` adds Windows column saying "experimental (research build), not production" **until**
   §8 smoke test evidence PR-comment exists; wording updated only alongside evidence.
6. Operation-mapping table (§5) reproduced adjacent to code as `//!` header comment in
   `src/mount/windows.rs` for reviewer tracing.
7. CI: windows-latest leg added (§7) — mandatory before merge; no flaky retry masks.
8. Smoke test §8 executed at least once; result block (hostname-class, WinFsp version, build SHA,
   outcome per vector) appended in PR description.
9. Known-gaps appendix lists every consciously-skipped op (e.g., ADS, symlinks) with milestone tag
   so future contributors see the frontier.
10. Zero changes to public API of `EncryptedFs`/traits without maintainer nod — this PR touches
    *mount layer only* (plus `Cargo.toml`/`docs/`/`README.md`).

---

## References (selection)

- WinFsp project & licensing page (author's canonical source; version range pinned in the
  implementation PR at citation time): https://github.com/winfsp/winfsp
- WinFsp FUSE compatibility layer description: `doc/WinFsp-FUSE` shipped with installer sources.
- fuse3 crate semantics referenced from vendored usage already in `src/mount/linux.rs`.
- Prior art / compatibility analogues: rclone WinFsp (winfsp support bundled), Cryptomator
  (WinFsp license posture statement on their site), sshfs-win.

*Research compiled 2027-01-01 by quanta335-arch for Opire reward on this issue; carried the
licensing, dependency and CI decisions forward verbatim from in-repo conventions so reviewers can
diff expectations linearly.*
