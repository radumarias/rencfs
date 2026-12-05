# Windows Support — Implementation Research

This note documents a *truthful* research path for a native Windows mount implementation of rencfs. It does not claim rencfs mounts on Windows today; it scopes the work and its acceptance criteria.

## 1. Recommended backend: WinFsp

**WinFsp** (Windows File System Proxy) is the FUSE-equivalent for Windows and the recommended backend. It exposes a user-mode C API (`FSP_FILE_SYSTEM_INTERFACE`) that maps almost 1:1 to FUSE's operations, which means `src/mount/linux.rs` (a fuser/FUSE3 implementation) can be ported with minimal semantic drift.

Alternatives considered and rejected:

- **Dokany** — similar user-mode proxy, but WinFsp has better kernel-signing support, a stable ABI, and wider production adoption (used by SSHFS-Win, rclone's winfsp backend, and cryptomator-style tools).
- **Own kernel driver (minifilter)** — full control but requires WHQL/MS signing, a much larger maintenance surface, and reintroduces the kernel-mode memory-safety risks rencfs deliberately avoids.

## 2. WinFsp licensing / attribution

WinFsp is licensed under **GPLv3 with a FLOSS exception**. The FLOSS exception permits linking from an `MIT OR Apache-2.0` project **provided the combination is not distributed as a monolithic proprietary product**. Concretely:

- rencfs keeps its own license (`MIT OR Apache-2.0`);
- the WinFsp *runtime* is installed separately by the end user (the same model FUSE uses on Linux);
- rencfs links against the WinFsp *DLL* at runtime via `winfsp-sys` (which itself is MIT), not by copying WinFsp source;
- attribution: the README + `THIRD_PARTY.md` must note WinFsp usage and its GPLv3+FLOSS-exception terms.

Action item before merge: confirm with a licensing review that dynamic (delay-load) linking to the WinFsp DLL keeps rencfs conformant.

## 3. Windows-only dependency & delay-load build shape

`Cargo.toml` gains a `[target.'cfg(windows)'.dependencies]` section so Windows-only crates are not compiled on Linux/macOS:

```toml
[target.'cfg(windows)'.dependencies]
winfsp = "0.11"            # or winfsp-sys + a thin safe wrapper
windows-sys = { version = "0.59", features = ["Win32_Storage_FileSystem", ...] }
```

The WinFsp DLL is **delay-loaded** (not statically linked), so the binary still builds on a machine without WinFsp installed, and the user installs WinFsp separately. A `#[cfg(windows)]` module gate keeps the existing Linux/macOS builds untouched.

## 4. Proposed `src/mount/windows.rs` architecture

Mirror the existing layering so the platform module stays thin:

```
src/mount/windows.rs
  ├── struct WindowsFs { fs: EncryptedFs, ... }
  ├── impl winfsp::FileSystem for WindowsFs   // the WinFsp callback table
  └── pub async fn mount(...)                 // init WinFsp, register, serve
```

`windows.rs` reuses the existing `EncryptedFs` layer unchanged (open/read/write/create/rename all live there). The platform module only translates WinFsp callbacks into `EncryptedFs` calls and maps error codes — the same split `linux.rs` already has.

## 5. Operation mapping (WinFsp callbacks → rencfs methods)

| WinFsp callback | rencfs (EncryptedFs) method | Notes |
|---|---|---|
| `GetVolumeInfo` | (static) | volume size, case sensitivity, file name length |
| `GetSecurityByName` / `Create` | `create` | map `FILE_FLAG` / share modes to open flags |
| `Open` / `Create` | `open` | translate access masks |
| `Read` / `ReadDirectory` | `read` / `readdir` | buffer into `FSP_FSCTL_TRANSACT_RSP` |
| `Write` | `write` | respect `Irp->Mdl` length + offset |
| `GetFileInfo` | `getattr` / `stat` | fill `FILE_INFO` (size, timestamps, attrs) |
| `SetFileInfo` / `SetBasicInfo` | `setattr` / `rename` | metadata + rename |
| `Cleanup` / `Close` | `close` | release handles |
| `Flush` | `fsync` | durability |

## 6. Windows metadata & unsupported NTFS features (first milestone)

- **Supported**: regular files, directories, read/write/seek, create/delete/rename, size + mtime, case-insensitive lookups (NTFS default).
- **Deferred / unsupported for milestone 1**: hard links, alternate data streams (ADS), extended attributes (EAs), ACLs/ACL inheritance, sparse files, compression, reparse points/symlinks (or support only directory symlinks), and 8.3 short-name generation.
- Metadata mapping: rencfs timestamps → NTFS `FILETIME` (100ns since 1601). Windows `FILE_ATTRIBUTE_*` flags are synthesized from the encrypted metadata.

## 7. Build/CI plan & smoke test

CI (`.github/workflows/ci.yml`): add a `windows-latest` job that runs `cargo build --target x86_64-pc-windows-msvc` (with WinFsp installed via `choco install winfsp` or a cache action) and `cargo test`. Full mount tests stay manual because a CI runner cannot mount reliably.

Manual smoke test (documented in `docs/windows-support.md`):

1. Install WinFsp from winfsp.dev.
2. `cargo build --release`.
3. Create a test volume and mount it to a drive letter / folder.
4. Copy a file in, read it back, verify round-trip integrity (hash match), then unmount.

## 8. Acceptance criteria for a truthful first PR

- [ ] Builds on `x86_64-pc-windows-msvc` with WinFsp as a runtime (delay-loaded) dependency.
- [ ] Mounts a new encrypted volume to a Windows folder, unmounts cleanly.
- [ ] Passes the manual smoke test (write/read/verify hash, delete, rename).
- [ ] `EncryptedFs` layer is unchanged; all Windows logic lives in `src/mount/windows.rs`.
- [ ] `THIRD_PARTY.md` / README note WinFsp licensing + attribution.
- [ ] Unsupported NTFS features are documented as out-of-scope for milestone 1.

---

*This note is research/design intent. It makes no claim that Windows mounting is implemented or working today.*
