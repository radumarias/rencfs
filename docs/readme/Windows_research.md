# Windows implementation research

> **Status:** research only. `rencfs` does **not** mount on Windows today. On non-Linux targets
> [`src/mount/dummy.rs`](../../src/mount/dummy.rs) is compiled and `mount()` returns
> `FsError::Other("Dummy implementation")`. This note describes the proposed path to a native
> implementation and what a first implementation PR must prove.

## 1. Goal and scope

Mount an encrypted `data_dir` as a drive letter (e.g. `R:`) or an empty NTFS directory on Windows,
reusing the existing platform-independent [`EncryptedFs`](../../src/encryptedfs.rs) layer unchanged.
Only a new mount backend is needed: everything below `EncryptedFs` (crypto, inode store, directory
entries, key handling, `passwd`) is already OS-agnostic.

Out of scope for the first milestone: GUI, installer, Windows service, ACLs, alternate data
streams, reparse points, hard links.

## 2. Backend options

| Option | How it works | Pros | Cons | Verdict |
|---|---|---|---|---|
| **[WinFsp](https://winfsp.dev/)** | Kernel driver + user-mode DLL; FS implemented through `FSP_FILE_SYSTEM_INTERFACE` callbacks | Mature, actively maintained, used by rclone, sshfs-win, Cryptomator, KeePass plugins; good NTFS semantics; signed driver; Rust bindings exist ([`winfsp`](https://crates.io/crates/winfsp) / [`winfsp-sys`](https://crates.io/crates/winfsp-sys) from the `winfsp-rs` project) | Requires the user to install WinFsp; GPLv3 with FLOSS exception (see §3) | **Recommended** |
| WinFsp FUSE compatibility layer (`winfsp-fuse`) | Exposes a FUSE 2.8 C API on top of WinFsp | Could in theory reuse FUSE-style code | `fuse3` crate talks to `/dev/fuse` directly, not the libfuse C API, so the existing [`linux.rs`](../../src/mount/linux.rs) cannot be reused as-is; POSIX semantics mapped twice | Rejected |
| [Dokany](https://dokan-dev.github.io/) | Kernel driver + user-mode library | LGPL/MIT licensed; Rust crate [`dokan`](https://crates.io/crates/dokan) | Historically less stable, slower, smaller maintenance pool; separate driver install as well | Fallback if WinFsp licensing is unacceptable |
| [ProjFS](https://learn.microsoft.com/en-us/windows/win32/projfs/projected-file-system) | Windows built-in "projected" FS (used by VFS for Git) | No third-party driver | Hydrates files to real disk (plaintext would land on disk — defeats encryption); not a general FS | Rejected |
| Cloud Filter API | OneDrive-style placeholders | Built-in | Same plaintext-on-disk problem | Rejected |
| Own kernel driver | Write a minifilter / FSD | Full control | Needs EV code signing + WHQL, huge effort | Rejected |
| WebDAV / SMB server on localhost | Serve decrypted content over a network protocol, map as network drive | No driver | Poor semantics and performance, exposes a network surface | Rejected (possible later fallback) |

## 3. Licensing checkpoint

`rencfs` is `MIT OR Apache-2.0`. WinFsp is **GPLv3 with a FLOSS exception** that allows linking
from software released under an OSI-approved free license (MIT and Apache-2.0 qualify) without that
software becoming GPL. Points to confirm with the maintainer before merging an implementation:

- The binary would **dynamically load** `winfsp-x64.dll` / `winfsp-a64.dll` from the user's WinFsp
  install; we do not redistribute WinFsp itself.
- The `winfsp` / `winfsp-sys` Rust crates have their own license (check at the time of the PR —
  currently GPL-3.0 with the same FLOSS exception); record it in the PR description.
- Add an attribution line to the README ("Windows support uses WinFsp — Copyright Bill Zissimopoulos")
  as the WinFsp license requests.
- Proprietary downstream users of the `rencfs` library would be affected only if they enable the
  Windows mount path; the core `EncryptedFs` crate surface remains `MIT OR Apache-2.0`.
  Consider putting the Windows mount behind a cargo feature (e.g. `winfsp`) so library users can
  opt out.

If any of this is unacceptable, Dokany (LGPL-3.0 / MIT) is the fallback backend; the architecture
below stays the same.

## 4. Dependency and build shape

Windows-only dependencies, mirroring how `fuse3` is gated for Linux in `Cargo.toml`:

```toml
[target.'cfg(target_os = "windows")'.dependencies]
winfsp = { version = "<pin at PR time>", default-features = false, features = ["delayload"] }

[target.'cfg(target_os = "windows")'.build-dependencies]
winfsp = { version = "<pin at PR time>", default-features = false, features = ["build", "delayload"] }
```

`build.rs` (Windows only):

```rust
fn main() {
    #[cfg(target_os = "windows")]
    winfsp::build::winfsp_link_delayload();
}
```

Why **delay-load**: the WinFsp DLL lives in `C:\Program Files (x86)\WinFsp\bin` and is not on
`PATH`. With delay-loading, `rencfs.exe` starts without WinFsp installed (so `passwd`, `--help`,
etc. still work) and the DLL is located from the registry at mount time via `winfsp::winfsp_init()`.
If it is missing, `mount()` must return a clear error: "WinFsp is not installed, get it from
https://winfsp.dev/rel/".

Build prerequisites (document in `Build_from_Source.md`): Rust MSVC toolchain, LLVM/`libclang`
(bindgen for `winfsp-sys`), and WinFsp installed with the **Developer** component.

## 5. Proposed architecture

```
src/mount.rs
├── #[cfg(target_os = "linux")]   mod linux;    // fuse3, unchanged
├── #[cfg(target_os = "windows")] mod windows;  // new, WinFsp
└── #[cfg(not(any(target_os = "linux", target_os = "windows")))] mod dummy;
```

`src/mount/windows.rs` provides the same two types the other backends do:

- `MountPointImpl` implementing `MountPoint` (`new` + `async fn mount`). `mount()`:
  1. calls `winfsp::winfsp_init()` (fails cleanly if WinFsp is missing);
  2. builds `EncryptedFs::new(data_dir, password_provider, cipher, read_only)`;
  3. creates a `FileSystemHost` with `VolumeParams` (sector size 4096, case-preserving, Unicode
     names, `file_info_timeout`, `volume_serial_number`, `filesystem_name = "rencfs"`, read-only
     flag when `read_only`);
  4. `host.mount(mountpoint)` then `host.start()` (WinFsp dispatcher threads);
  5. returns a `MountHandle` wrapping `MountHandleInnerImpl`.
- `MountHandleInnerImpl` implementing `Future<Output = io::Result<()>>` + `MountHandleInner::unmount`,
  which calls `host.stop()` / `host.unmount()` and drops the host.

The WinFsp context type (`RencfsWinFs`) holds `Arc<EncryptedFs>` and a `tokio::runtime::Handle`.
WinFsp callbacks are **synchronous** and run on WinFsp's own threads, while `EncryptedFs` is async,
so each callback does `handle.block_on(fs.op(...))` (safe because WinFsp threads are not tokio
worker threads). The `FileContext` is a small struct `{ ino: u64, fh: u64, is_dir: bool,
delete_on_close: AtomicBool }`.

Path → inode resolution: WinFsp passes full paths (`\dir\file.txt`). Resolve by walking components
from `ROOT_INODE` with `EncryptedFs::find_by_name(parent, &SecretString)`. Cache in the context only
if profiling shows a need.

`mount::umount(mountpoint)` currently shells out to `umount`; on Windows it should be a no-op that
returns an error explaining to stop the running `rencfs` process (WinFsp mounts are owned by the
process).

`allow_root` / `allow_other` have no direct equivalent; ignore them on Windows and log a warning.
The default WinFsp security descriptor grants access to the mounting user only.

## 6. Operation mapping

| WinFsp callback | rencfs (`EncryptedFs`) | Notes |
|---|---|---|
| `get_volume_info` | constant / host disk free space of `data_dir` | |
| `get_security_by_name` | path resolve + `get_attr` | return attributes + default security descriptor |
| `create` | `create(parent, name, CreateFileAttr, read, write)` | `FILE_DIRECTORY_FILE` → `FileType::Directory` |
| `open` | path resolve + `open(ino, read, write)` | dirs: no handle, just `ino` |
| `overwrite` | `set_len(ino, 0)` | honour `FILE_SUPERSEDE` / `FILE_OVERWRITE` |
| `read` | `read(ino, offset, buf, fh)` | EOF → `STATUS_END_OF_FILE` |
| `write` | `write(ino, offset, buf, fh)` | `write_to_eof` → offset = current `len(ino)`; `constrained_io` → clamp to size |
| `flush` | `flush(fh)` | `flush(None)` = volume flush → no-op |
| `get_file_info` | `get_attr(ino)` | map `FileAttr` → `FSP_FSCTL_FILE_INFO` (§7) |
| `set_basic_info` | `set_attr(ino, SetFileAttr)` | times only |
| `set_file_size` | `set_len(ino, size)` | ignore `set_allocation_size=true` unless shrinking below size |
| `read_directory` | `read_dir_plus(ino)` | add `.`/`..` for non-root; respect `marker` for paging |
| `rename` | `rename(parent, name, new_parent, new_name)` | `replace_if_exists=false` and target exists → `STATUS_OBJECT_NAME_COLLISION` |
| `set_delete` / `can_delete` | `read_dir` emptiness check | non-empty dir → `STATUS_DIRECTORY_NOT_EMPTY` |
| `cleanup` (with `FspCleanupDelete`) | `remove_file` / `remove_dir` | deletion happens here, not in `close` |
| `close` | `release(fh)` | |

`FsError` → `NTSTATUS` mapping (in `windows.rs`): `InodeNotFound`/`NotFound` →
`STATUS_OBJECT_NAME_NOT_FOUND`, `AlreadyExists` → `STATUS_OBJECT_NAME_COLLISION`, `NotEmpty` →
`STATUS_DIRECTORY_NOT_EMPTY`, `InvalidInodeType` → `STATUS_FILE_IS_A_DIRECTORY` /
`STATUS_NOT_A_DIRECTORY`, `ReadOnly` → `STATUS_MEDIA_WRITE_PROTECTED`, `InvalidPassword` →
`STATUS_ACCESS_DENIED`, anything else → `STATUS_INTERNAL_ERROR` (logged).

## 7. Windows metadata decisions (first milestone)

- **Times:** `crtime` → `CreationTime`, `atime` → `LastAccessTime`, `mtime` → `LastWriteTime`,
  `ctime` → `ChangeTime`; convert `SystemTime` ↔ FILETIME (100 ns since 1601-01-01).
- **Attributes:** directories → `FILE_ATTRIBUTE_DIRECTORY`; files → `FILE_ATTRIBUTE_NORMAL`;
  `perm & 0o200 == 0` → `FILE_ATTRIBUTE_READONLY`. Hidden/system/archive bits are not persisted.
- **Sizes:** `FileSize = size`, `AllocationSize = size` rounded up to 4096.
- **IndexNumber:** `ino` (stable, unique).
- **Names:** case-preserving, **case-sensitive** lookup (matches how names are stored today);
  advertise `case_sensitive_search = true`. Revisit case-insensitive lookup later.
- **Owner:** POSIX `uid`/`gid` are ignored; new files get the mounting user's default SD.

Not supported in milestone 1 (return `STATUS_INVALID_DEVICE_REQUEST` or don't advertise the flag):
alternate data streams, extended attributes, reparse points / symlinks, hard links, ACL persistence,
oplocks beyond WinFsp defaults, sparse files, compression, 8.3 short names.

## 8. Build / CI plan

1. Add a `windows-latest` job that installs WinFsp (`choco install winfsp -y` or the MSI from
   GitHub releases, including the Developer feature) and runs `cargo build`, `cargo clippy
   --all-targets`, and `cargo test --lib` (the `EncryptedFs` tests do not need a mount).
2. Keep a job without WinFsp that only runs `cargo check --target x86_64-pc-windows-msvc` to prove
   delay-load keeps the crate building and the binary starting without the DLL.
3. Integration test (optional, Windows CI only): mount into a temp dir, write/read/rename/delete a
   file, unmount.

## 9. Manual smoke test (Windows host with WinFsp installed)

```powershell
cargo build --release
$env:RENCFS_PASSWORD = "test-pass"   # or enter it interactively
.\target\release\rencfs.exe mount --mount-point R: --data-dir C:\rencfs-data
# in another terminal:
mkdir R:\dir1
Set-Content R:\dir1\a.txt "hello"
Get-Content R:\dir1\a.txt          # -> hello
Rename-Item R:\dir1\a.txt b.txt
Copy-Item C:\Windows\notepad.exe R:\dir1\
fc.exe /b C:\Windows\notepad.exe R:\dir1\notepad.exe   # -> no differences
Remove-Item R:\dir1 -Recurse
Get-ChildItem C:\rencfs-data -Recurse                  # only encrypted names/content
# stop with Ctrl+C in the first terminal; R: disappears
```

Also check: opening/saving a file in Notepad and Office (exercise `overwrite`, rename-on-save),
Explorer browsing, read-only mount (`--read-only`) rejects writes.

## 10. Acceptance criteria for the first implementation PR

- [ ] `src/mount/windows.rs` exists; `dummy.rs` is used only for targets that are neither Linux
      nor Windows.
- [ ] Linux build and behaviour unchanged (`cargo test` green on Linux CI).
- [ ] Windows CI builds, passes clippy and `cargo test --lib`.
- [ ] Binary starts without WinFsp installed and prints a clear error only when mounting.
- [ ] Smoke test from §9 passes on a real Windows 10/11 host; output pasted in the PR.
- [ ] Unsupported features from §7 fail with a defined `NTSTATUS`, not a panic.
- [ ] WinFsp license / attribution handled as in §3 and approved by the maintainer.
- [ ] README updated: Windows listed as supported (with WinFsp prerequisite) only once the above
      are met; `Testing.md` "Testing on Windows" item ticked.
