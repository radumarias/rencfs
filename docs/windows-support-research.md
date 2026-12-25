# Windows support: implementation research

This document researches how rencfs could run natively on Windows. It is a
research/design document only; it does not change any existing behaviour.

## 1. Current state

rencfs is an encrypted file system in Rust. Today the mount layer is
Linux-only:

- `Cargo.toml` pulls in `fuser` (FUSE bindings) and `libc` unconditionally,
  so the crate does not even build for a Windows target.
- The platform-specific surface is concentrated in `src/mount/` and in the
  FUSE operation implementations that sit on top of `src/encryptedfs.rs`.
  The crypto (`src/crypto.rs`, `src/crypto_read.rs`, `src/crypto_write.rs`),
  key derivation (`src/key_derivation.rs`) and the on-disk layout
  (`src/encryptedfs.rs`) are platform independent and should be reused
  unchanged, so a vault created on Linux stays readable on Windows.
- Unix assumptions leak through the FUSE layer: inode numbers, uid/gid,
  permission bits, hard links, symlinks, `mknod`, xattrs and case-sensitive
  path lookup. None of these map 1:1 onto Windows/NTFS semantics.

Conclusion: Windows support is a new mount backend plus a small portability
cleanup, not a rewrite of the encrypted file system itself.

## 2. Options for a Windows mount backend

| Option | Model | Rust bindings | Licence / cost | Fit for rencfs |
| --- | --- | --- | --- | --- |
| WinFsp | FUSE-like user-mode file system, drive letter or directory mount | `winfsp` crate (safe wrapper over winfsp-sys) | GPLv3 with a commercial licence exception for linking; the WinFsp driver must be installed by the user | Best fit: operation set is closest to FUSE, used by rclone, sshfs-win, Cryptomator-style tools |
| Dokan | FUSE-like user-mode file system | `dokan` crate | LGPL/MIT dual; driver install required | Viable fallback, smaller ecosystem, historically less actively maintained than WinFsp |
| ProjFS (Projected File System) | Microsoft API for virtualising a directory tree (used by VFS for Git) | `windows` crate, raw COM-style callbacks | Built into Windows 10 1809+; no third-party driver | Designed for lazy hydration of a backing store, not for a general encrypted volume; write semantics and placeholder files fight the rencfs model |
| Cloud Files API (CfAPI) | Sync-engine placeholders (OneDrive model) | `windows` crate | Built in | Wrong abstraction: it assumes a cloud provider and sync states, and files are materialised on disk |
| WebDAV / SMB loopback server | Serve the vault over a network protocol, mount as a network drive | pure Rust possible | No driver | Poor performance, credential handling, offline behaviour and locking semantics are all wrong for a local encrypted FS |
| WSL2 + Linux FUSE | Run the existing Linux build inside WSL2 and access via `\\wsl$` | none | Requires WSL2 | Zero code, worth documenting as a workaround, but it is not native Windows support: drive-letter integration, Explorer performance and autostart are weak |

Recommendation: **WinFsp as the primary backend**, Dokan only if WinFsp
licensing turns out to be a blocker, and document the WSL2 workaround for
users who need something today.

## 3. Recommended architecture

Keep one platform-independent core and two thin mount adapters:

```text
src/
  encryptedfs.rs        (unchanged: on-disk format, file/dir operations)
  crypto*.rs            (unchanged)
  mount/
    mod.rs              (cfg dispatch: linux -> fuse, windows -> winfsp)
    fuse.rs             (existing fuser implementation, cfg(unix))
    winfsp.rs           (new, cfg(windows))
```

Concrete steps:

1. Gate dependencies by target in `Cargo.toml`:

   ```toml
   [target.'cfg(unix)'.dependencies]
   fuser = { version = "...", features = ["abi-7-19"] }
   libc = "0.2"

   [target.'cfg(windows)'.dependencies]
   winfsp = "0.12"
   windows = { version = "0.58", features = ["Win32_Security", "Win32_Storage_FileSystem"] }
   ```

2. Extract the operations both backends need (lookup, readdir, open, read,
   write, create, mkdir, unlink, rmdir, rename, truncate, statfs) behind a
   small internal trait or plain functions on `EncryptedFs`, so the FUSE and
   WinFsp adapters only translate between OS callbacks and core calls.
   The core should stop exposing inode numbers and instead use paths plus
   an opaque file handle id, which both backends can supply.
3. Implement the WinFsp adapter mapping:

   | WinFsp callback | rencfs core operation | Notes |
   | --- | --- | --- |
   | `get_security_by_name` | lookup + stat | Synthesise a security descriptor; report the mounting user as owner |
   | `open` / `create` | open / create file | Keep the decrypted-stream state in the WinFsp file context |
   | `read` / `write` | `crypto_read` / `crypto_write` | Random access already supported by the chunked format; honour the requested offset/length exactly |
   | `read_directory` | readdir | Must return `.`/`..`-free, case-insensitive-unique names (see section 4) |
   | `set_file_size` / `set_basic_info` | truncate / chmod / utimens | Map timestamps; ignore or emulate permission bits |
   | `rename` | rename | Windows rename can replace an existing file only when the caller asks; respect `replace_if_exists` |
   | `cleanup` / `close` | flush + close | Flush encrypted chunks before reporting success so a crash cannot acknowledge lost writes |
   | `get_volume_info` | statfs | Report free space of the underlying vault volume |

4. Mount point handling: accept either a free drive letter (`R:`) or an
   empty NTFS directory, mirroring the Linux `mount` CLI argument. Unmount
   on Ctrl+C / service stop via the WinFsp host stop API.

## 4. Semantic mismatches to decide explicitly

- **Case sensitivity.** NTFS/Win32 lookups are case-insensitive but
  case-preserving; a Linux-created vault may contain `Foo` and `foo` in one
  directory. The Windows backend must pick a deterministic winner (or hide
  the colliding entry) and document it; silently merging them would corrupt
  data.
- **Reserved names and characters.** `CON`, `PRN`, `AUX`, `NUL`, `COM1`..,
  trailing dots/spaces and `<>:\"/\\|?*` cannot be represented through Win32.
  Such files created on Linux should be listed with an escaped name or
  hidden, never truncated into a different file.
- **Permissions.** Unix mode bits have no exact equivalent. Map
  read-only bit to `FILE_ATTRIBUTE_READONLY`, treat everything else as
  owner-full-access, and do not claim ACL enforcement.
- **Links.** Hard links and symlinks: WinFsp can expose reparse points, but
  the encrypted format would need to store link targets. Defer; return
  `STATUS_NOT_SUPPORTED` initially rather than faking copies.
- **Locking and memory mapping.** Windows applications expect byte-range
  locks and memory-mapped files (Office, SQLite). WinFsp supports both if
  the callbacks are implemented; they need tests with real applications,
  not just unit tests.
- **Path length and encoding.** Use `\\?\` long-path awareness for the vault
  directory and convert names as UTF-16 at the boundary; reject names that
  are not valid UTF-8 in the vault instead of lossy-converting them.
- **Timestamps.** NTFS uses 100ns FILETIME from 1601; convert at the
  adapter boundary and keep the on-disk format unchanged.

## 5. Packaging and UX

- The WinFsp driver is a separate, signed installer; rencfs cannot bundle
  it silently under its current licences. Ship an installer (MSI or NSIS)
  that checks for WinFsp, links to / optionally downloads the official
  WinFsp installer, and only then installs `rencfs.exe`.
- Code-sign `rencfs.exe` (Authenticode) to avoid SmartScreen friction; the
  kernel driver itself is already signed by the WinFsp project.
- Provide `rencfs mount --mountpoint R:` parity with Linux, plus a tray or
  service mode later; a console process that must stay open is acceptable
  for a first release if documented.
- Password entry must not echo: use `rpassword` (already cross-platform)
  and never accept the password as a plain CLI argument on Windows either,
  where command lines are visible to other processes.

## 6. Testing plan

- CI: add a `windows-latest` job that at minimum builds with
  `cargo build --target x86_64-pc-windows-msvc` and runs the
  platform-independent unit tests; install WinFsp in CI for an integration
  test that mounts a temp vault, writes/reads/renames/deletes files and
  unmounts.
- Cross-platform vault test: create a vault and files on Linux, open the
  same vault on Windows (and vice versa) in CI using a checked-in fixture
  vault with a known password.
- Application smoke tests: Explorer copy/paste, Notepad save, a large file
  (> chunk size, > 4 GiB if feasible), and an SQLite database opened from
  the mount to exercise locking/mmap.
- Edge cases from section 4 as explicit tests: case-colliding names,
  reserved names, read-only files, rename-over-existing.

## 7. Suggested incremental roadmap

1. Portability cleanup: cfg-gate `fuser`/`libc`, make the crate compile for
   `x86_64-pc-windows-msvc` with the mount command stubbed out.
2. Read-only WinFsp backend (lookup, readdir, open, read) behind a
   `windows` cargo feature.
3. Read-write backend (create, write, truncate, rename, delete) with the
   section 4 decisions documented in the README.
4. Installer, signing, CI mount tests, and user documentation including
   the WSL2 workaround for older releases.

Each step is independently reviewable, and step 1 alone already proves the
core is portable before any driver dependency is taken on.

## References

- WinFsp: https://winfsp.dev/ and the `winfsp` Rust crate
- Dokan: https://dokan-dev.github.io/
- Microsoft ProjFS: https://learn.microsoft.com/en-us/windows/win32/projfs/projected-file-system
- Microsoft Cloud Files API: https://learn.microsoft.com/en-us/windows/win32/cfapi/cloud-files-api-portal
