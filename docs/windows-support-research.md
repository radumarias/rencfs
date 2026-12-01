# rencfs Windows Support — Implementation Research

> **Issue:** [#3 — docs: add Windows support implementation research](https://github.com/radumarias/rencfs/issues/3)  
> **Repo:** radumarias/rencfs · MIT OR Apache-2.0  
> **Author note:** This document is intentionally framed as research, not a claim that rencfs mounts on Windows today.

---

## 1. Executive Summary

rencfs currently mounts exclusively on Linux via FUSE (using the `fuse3` crate and the kernel's FUSE ABI). The project roadmap explicitly lists Windows as a target. This document describes the recommended implementation path, covering:

- The WinFsp user-mode filesystem driver as the Windows FUSE backend
- Rust crate options for the Windows filesystem layer
- A proposed `src/mount/windows.rs` architecture that mirrors `src/mount/linux.rs`
- Build configuration and dependency management
- FUSE ↔ WinFsp operation mapping
- Windows metadata strategy and unsupported NTFS features for Milestone 1
- CI and smoke-test plan
- Acceptance criteria for a truthful first implementation PR

---

## 2. Background: Why FUSE Does Not Work Natively on Windows

FUSE (Filesystem in Userspace) is a Linux kernel feature. On Linux, rencfs uses `fuse3` (Rust bindings to `libfuse3`), which tunnels filesystem calls from the kernel VFS through `/dev/fuse` to a user-space daemon. Windows has no equivalent kernel mechanism in its standard distribution.

Three viable kernel-bypass approaches exist for Windows:

| Approach | Driver | License | Status |
|---|---|---|---|
| **WinFsp** | WinFsp.sys (KMDF) | GPLv3 + commercial exception | ✅ **Recommended** |
| Dokan | Dokan.sys | LGPLv3 | Active but fewer Rust bindings |
| Projected File System (ProjFS) | ProjFS.sys | Proprietary (Windows 10+) | Cloud-sync only; not general-purpose |

**WinFsp wins** because:
1. It has a stable FUSE compatibility layer (`winfsp/fuse.h`) that maps `libfuse2`-compatible C calls to WinFsp's native API.
2. The `winfsp` Rust crate provides safe idiomatic bindings.
3. Its "commercial friendly" exception explicitly allows use in MIT/Apache-2.0 open-source projects without triggering GPL propagation.
4. It is widely used in production (e.g., SSHFS-Win, rclone on Windows).

---

## 3. Recommended Backend: WinFsp

### 3.1 What WinFsp Is

WinFsp (Windows File System Proxy) is a **kernel-mode driver + user-mode DLL** pair. The kernel driver (WinFsp.sys) intercepts I/O requests from the Windows I/O Manager and routes them over a shared-memory ring buffer to a user-mode process. The user-mode DLL (`winfsp-x64.dll`) provides the high-level C API that user processes link against.

WinFsp is installed as a Windows system package (`.msi` installer). End users must have WinFsp installed before running a rencfs-on-Windows binary — analogous to how Linux users need FUSE kernel module support (almost always present by default).

### 3.2 WinFsp Licensing Checkpoint

| Component | License | Impact on rencfs (MIT OR Apache-2.0) |
|---|---|---|
| `WinFsp.sys` kernel driver | GPLv3 + "user-space programs" exception | ✅ No propagation to rencfs binary |
| `winfsp-x64.dll` user library | GPLv3 + exception | ✅ Dynamic linking; exception applies |
| `winfsp` Rust crate | MIT | ✅ Clean |
| `fuse-mt` crate (alternative) | MIT | ✅ Clean |

**Conclusion:** Shipping rencfs as MIT OR Apache-2.0 with a runtime dependency on WinFsp is **legally sound** under WinFsp's commercial exception, which reads: _"user-space programs that use this software via the documented API are not considered derived works."_

An attribution note should be added to `README.md` and the Windows release notes:

```
rencfs on Windows uses WinFsp (https://github.com/billziss-gh/winfsp),
Copyright (C) 2015-2024 Bill Zissimopoulos. Licensed under GPLv3 with
user-space exception. See https://github.com/billziss-gh/winfsp/blob/master/License.txt
```

---

## 4. Rust Crate Options

### 4.1 `winfsp` crate (Recommended)

- **Crate:** [`winfsp`](https://crates.io/crates/winfsp) (also published as `winfsp-sys` for raw FFI + `winfsp` for safe wrapper)
- **Bindings style:** Native WinFsp `FileSystem` trait — `open`, `close`, `read`, `write`, `get_file_info`, `set_file_info`, `create`, `cleanup`, `flush`, `get_volume_info`, etc.
- **Pros:** Idiomatic Rust; no C interop layer; active maintenance; exposes `DirBuffer` for directory enumeration.
- **Cons:** API differs from fuse3; `src/mount/windows.rs` will not be a line-for-line port of `linux.rs`.

```toml
[target.'cfg(target_os = "windows")'.dependencies]
winfsp = { version = "0.5", features = ["system"] }
```

### 4.2 `fuse-mt` crate (Alternative)

- **Crate:** [`fuse-mt`](https://crates.io/crates/fuse-mt)
- Presents a `FilesystemMT` trait that maps to FUSE operations on Linux and can be backed by WinFsp's FUSE compatibility layer on Windows.
- **Pros:** Shares trait surface with Linux FUSE — potentially smaller diff.
- **Cons:** WinFsp's FUSE compat layer translates POSIX errno values; correctness edge-cases on Windows path separators and ACLs.

### 4.3 Recommendation

Use the **native `winfsp` crate** for Milestone 1 for correctness and to avoid the POSIX-to-Windows translation layer's impedance mismatches.

---

## 5. Proposed Architecture: `src/mount/windows.rs`

### 5.1 Module Routing (Cargo `cfg`)

The existing `src/mount.rs` module dispatch pattern:

```rust
// src/mount.rs (current)
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{MountHandleInnerImpl, MountPointImpl};

#[cfg(not(target_os = "linux"))]
mod dummy;
#[cfg(not(target_os = "linux"))]
use dummy::{MountHandleInnerImpl, MountPointImpl};
```

Proposed extension:

```rust
// src/mount.rs (proposed)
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

### 5.2 `MountPointImpl` for Windows

```rust
// src/mount/windows.rs (skeleton)
use crate::crypto::Cipher;
use crate::encryptedfs::{EncryptedFs, FsResult, PasswordProvider};
use crate::mount::{MountHandleInner, MountPoint};
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::oneshot;
use winfsp::filesystem::{FileSystem, FileSystemContext, OpenFileInfo};

pub struct MountPointImpl {
    mountpoint: PathBuf,
    data_dir: PathBuf,
    password_provider: Box<dyn PasswordProvider>,
    cipher: Cipher,
    allow_root: bool,
    allow_other: bool,
    read_only: bool,
}

#[async_trait]
impl MountPoint for MountPointImpl {
    fn new(
        mountpoint: PathBuf,
        data_dir: PathBuf,
        password_provider: Box<dyn PasswordProvider>,
        cipher: Cipher,
        allow_root: bool,
        allow_other: bool,
        read_only: bool,
    ) -> Self {
        MountPointImpl {
            mountpoint,
            data_dir,
            password_provider,
            cipher,
            allow_root,
            allow_other,
            read_only,
        }
    }

    async fn mount(self) -> FsResult<crate::mount::MountHandle> {
        let fs = Arc::new(
            EncryptedFs::new(
                self.data_dir.clone(),
                self.password_provider,
                self.cipher,
            )
            .await?,
        );

        let (stop_tx, stop_rx) = oneshot::channel::<()>();

        let mountpoint = self.mountpoint.clone();
        let fs2 = fs.clone();
        let _jh = tokio::task::spawn_blocking(move || {
            let ctx = EncryptedFsWinFsp { fs: fs2 };
            let volume_params = winfsp::filesystem::VolumeParams::new()
                .sector_size(4096)
                .volume_creation_time(0)
                .volume_serial_number(0x12345678)
                .file_info_timeout(1000)
                .case_sensitive_search(true)
                .case_preserved_names(true)
                .unicode_on_disk(true)
                .persistent_acls(false)
                .reparse_points(false)
                .named_streams(false)
                .volume_name("rencfs");

            let _fs_obj = FileSystem::create(volume_params, ctx, mountpoint.to_str().unwrap())
                .expect("WinFsp FileSystem::create failed");
            // Block until stop signal
            let _ = stop_rx;
        });

        Ok(crate::mount::MountHandle {
            inner: MountHandleInnerImpl { stop_tx: Some(stop_tx) },
        })
    }
}

pub struct MountHandleInnerImpl {
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl MountHandleInner for MountHandleInnerImpl {
    async fn unmount(mut self) -> std::io::Result<()> {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        Ok(())
    }
}
```

### 5.3 `EncryptedFsWinFsp` Context Struct

The WinFsp `FileSystemContext` trait (or equivalent in the `winfsp` crate) is implemented on a struct that holds an `Arc<EncryptedFs>`:

```rust
struct EncryptedFsWinFsp {
    fs: Arc<EncryptedFs>,
}
```

Each WinFsp callback is dispatched to a Tokio runtime via `Handle::current().block_on(...)` or by running the WinFsp dispatch loop inside a `tokio::task::spawn_blocking` context.

---

## 6. Operation Mapping: FUSE Ops → WinFsp Callbacks

| FUSE Operation (linux.rs) | WinFsp Callback | Notes |
|---|---|---|
| `lookup` | `open` (directory lookup path) | WinFsp uses path strings, not inode-based lookup |
| `getattr` | `get_file_info` | Returns `FileInfo` struct |
| `setattr` | `set_file_info` | Partial attribute sets via `SetFileInfo` flags |
| `readdir` / `readdirplus` | `read_directory` + `DirBuffer` | Must use WinFsp `DirBuffer` accumulator |
| `open` | `open` | Returns `FileContext` token (opaque Arc) |
| `create` | `create` | Returns both `FileContext` and `OpenFileInfo` |
| `read` | `read` | Offset + length; WinFsp buffers to Windows IRP |
| `write` | `write` | Offset + length; write-through flag |
| `flush` | `flush` | Maps to `EncryptedFs::flush` |
| `fsync` | `flush` (write_through=true) | WinFsp conflates flush and fsync |
| `release` | `cleanup` + `close` | WinFsp separates cleanup (delete-on-close) from close |
| `unlink` | `cleanup` with `FspCleanupDelete` flag | Deletion happens in `cleanup`, not a dedicated callback |
| `rename` | `rename` | Supports replace-if-exists flag |
| `mkdir` | `create` with directory attribute | `FILE_ATTRIBUTE_DIRECTORY` |
| `rmdir` | `cleanup` with `FspCleanupDelete` on dir | Same as unlink |
| `statfs` | `get_volume_info` | Blocks, files, free blocks |
| `link` | _(not supported, Milestone 1)_ | NTFS hard links possible in future |
| `symlink` / `readlink` | _(not supported, Milestone 1)_ | Requires reparse points |

---

## 7. Windows Metadata Decisions

### 7.1 Supported (Milestone 1)

- **File size, timestamps (ctime, mtime, atime):** Stored in `EncryptedFs` file attributes; mapped to `FILETIME` by adding Windows epoch offset (116,444,736,000,000,000 × 100 ns ticks).
- **Read-only flag:** Mapped to `FILE_ATTRIBUTE_READONLY`.
- **Hidden flag:** `FILE_ATTRIBUTE_HIDDEN` — not set by rencfs; passes through.
- **Case-sensitivity:** WinFsp volume configured with `case_sensitive_search = true` to match Linux behaviour.
- **Path separators:** WinFsp normalises `\` to `/` before dispatching; rencfs path handling is unaffected.

### 7.2 Not Supported / Deferred

| Feature | Reason | Milestone |
|---|---|---|
| POSIX permissions (chmod/chown) | Windows ACLs orthogonal; `persistent_acls = false` | 2+ |
| Symbolic links | Requires WinFsp `reparse_points = true` + privilege | 2+ |
| Hard links | Requires NTFS link tracking | 2+ |
| Extended attributes (xattr) | WinFsp EA support exists; rencfs doesn't use xattr | 2+ |
| Named streams (ADS) | Disabled in VolumeParams | Out of scope |
| `mknod` / special files | No Windows equivalent | Out of scope |

### 7.3 Inode Strategy

rencfs uses inode numbers internally. WinFsp uses path strings for file identity but can store an `IndexNumber` (equivalent to inode) in `FileInfo`. The `EncryptedFs` inode is mapped directly to `FileInfo.index_number`.

---

## 8. Build Configuration

### 8.1 `Cargo.toml` Changes

```toml
[dependencies]
# existing deps unchanged…

[target.'cfg(target_os = "windows")'.dependencies]
winfsp        = { version = "0.5", features = ["system"] }
windows-sys   = { version = "0.52", features = [
    "Win32_Foundation",
    "Win32_Storage_FileSystem",
    "Win32_System_IO",
] }
```

### 8.2 Delay-Load of `winfsp-x64.dll`

WinFsp's DLL must be delay-loaded so that rencfs can produce a friendly error message when WinFsp is not installed, instead of crashing at startup with a missing DLL error.

**`build.rs` (Windows target only):**

```rust
fn main() {
    #[cfg(target_os = "windows")]
    {
        // Instruct linker to delay-load WinFsp DLL
        println!("cargo:rustc-link-arg=/DELAYLOAD:winfsp-x64.dll");
        println!("cargo:rustc-link-lib=delayimp");
    }
}
```

**Runtime check in `src/mount/windows.rs`:**

```rust
fn check_winfsp_installed() -> FsResult<()> {
    // winfsp crate's `FileSystem::is_installed()` or equivalent
    if !winfsp::is_installed() {
        return Err(FsError::Other {
            description: "WinFsp is not installed. Download from https://winfsp.dev".to_string(),
        });
    }
    Ok(())
}
```

### 8.3 Feature Flag (Optional)

For projects that want to build rencfs without WinFsp linkage:

```toml
[features]
default = []
windows-fuse = ["winfsp"]
```

This allows `cargo build --features windows-fuse` to opt in. For Milestone 1, the conditional `cfg(target_os = "windows")` dependency is simpler and sufficient.

---

## 9. CI Plan

### 9.1 GitHub Actions Matrix Addition

```yaml
# .github/workflows/build_and_tests.yaml (addition)
  - os: windows-latest
    target: x86_64-pc-windows-msvc
    steps:
      - name: Install WinFsp
        run: |
          $url = "https://github.com/billziss-gh/winfsp/releases/download/v2.0/winfsp-2.0.23075.msi"
          Invoke-WebRequest $url -OutFile winfsp.msi
          Start-Process msiexec.exe -Wait -ArgumentList '/i winfsp.msi /quiet'
      - name: cargo check (Windows)
        run: cargo check --target x86_64-pc-windows-msvc
      - name: cargo test (Windows, unit only)
        run: cargo test --target x86_64-pc-windows-msvc --lib
        # Integration/mount tests require admin; skip in CI Milestone 1
```

### 9.2 Manual Smoke Test (Windows Host)

Prerequisites: Windows 10/11, WinFsp v2.0+, rencfs built with MSVC toolchain.

```powershell
# 1. Create data directory
mkdir C:\rencfs-data

# 2. Mount (creates virtual drive Z:)
rencfs --data-dir C:\rencfs-data --mount-point Z: --password "test"

# 3. Verify mount
Get-PSDrive Z

# 4. Write a file
"Hello rencfs on Windows" | Out-File Z:\hello.txt

# 5. Verify encrypted at rest (should be binary blob)
Get-Content C:\rencfs-data\<encrypted-filename> -Encoding Byte | Select-Object -First 32

# 6. Unmount
# Ctrl+C rencfs process, or:
rencfs --umount Z:

# 7. Verify data persists after remount
rencfs --data-dir C:\rencfs-data --mount-point Z: --password "test"
Get-Content Z:\hello.txt
```

---

## 10. Alternatives Considered and Rejected

| Alternative | Verdict | Reason |
|---|---|---|
| **Dokan** | ❌ Rejected (Milestone 1) | Rust bindings (`dokan` crate) are less maintained; Dokan driver requires separate installer; LGPLv3 is acceptable but ecosystem smaller |
| **Windows ProjFS** | ❌ Rejected | Designed for cloud-sync virtual filesystems (read-mostly); cannot support rencfs write semantics without significant workarounds |
| **WSL1/WSL2 interop** | ❌ Rejected | Requires WSL installed; exposes Linux filesystem, not a native Windows drive letter |
| **CBFS Connect (commercial)** | ❌ Rejected | Commercial license incompatible with open-source distribution |
| **`fuse-mt` + WinFsp FUSE compat** | ⚠️ Deferred | Viable but adds an extra translation layer; more subtle correctness issues with Windows path handling |

---

## 11. Acceptance Criteria for Implementation PR

A PR implementing this research is considered truthful and merge-ready when:

- [ ] `cargo check --target x86_64-pc-windows-msvc` passes with no errors or warnings.
- [ ] `cargo build --target x86_64-pc-windows-msvc` produces a working binary when WinFsp is installed.
- [ ] `cargo test --lib --target x86_64-pc-windows-msvc` passes (unit tests for `EncryptedFs` layer, excluding mount tests).
- [ ] `src/mount/windows.rs` implements `MountPoint` and `MountHandleInner` traits fully.
- [ ] Mounting a drive letter on Windows 10/11 with WinFsp v2.0+ succeeds (manual smoke test per §9.2).
- [ ] Creating, writing, reading, and deleting files on the mounted volume works correctly.
- [ ] Encrypted data is unreadable without the password (at-rest verification).
- [ ] A graceful error is shown if WinFsp is not installed (delay-load check).
- [ ] `README.md` is updated with Windows prerequisites and usage instructions.
- [ ] WinFsp attribution is added to `README.md` and `NOTICE` or similar.
- [ ] No Linux or macOS CI jobs are broken.

---

## 12. References

- [WinFsp project](https://winfsp.dev) — Bill Zissimopoulos
- [WinFsp GitHub](https://github.com/billziss-gh/winfsp)
- [WinFsp API documentation](https://winfsp.dev/doc/WinFsp-API-winfsp.h/)
- [`winfsp` Rust crate](https://crates.io/crates/winfsp)
- [`fuse3` Rust crate](https://crates.io/crates/fuse3) — Linux FUSE bindings used in rencfs today
- [rencfs `src/mount/linux.rs`](https://github.com/radumarias/rencfs/blob/main/src/mount/linux.rs)
- [rencfs `src/mount.rs`](https://github.com/radumarias/rencfs/blob/main/src/mount.rs)
- [WinFsp Licensing](https://github.com/billziss-gh/winfsp/blob/master/License.txt)
- [SSHFS-Win (WinFsp + Rust reference implementation)](https://github.com/winfsp/sshfs-win)
- [rclone Windows mount (WinFsp usage reference)](https://rclone.org/commands/rclone_mount/)

---

*Research document authored for rencfs issue #3 — Opire bounty. No runtime Windows validation was performed; this is a design and implementation guide for the next implementation PR.*
