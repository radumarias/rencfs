# Windows support: implementation research

**Status: research, not a working mount.** This document records what a first
Windows implementation would look like, what it deliberately does not do, and
what has to be verified on a Windows host before anyone can claim otherwise. No
part of this should be read as "rencfs mounts on Windows today".

The companion code is `src/mount/windows.rs`, gated behind
`#[cfg(target_os = "windows")]` in `src/mount.rs`. It has **not been compiled**:
there was no Windows host and no WinFSP toolchain available to the author. The
existing Linux and dummy backends are untouched and still compile on their own
platforms.

## 1. Backend choice

| Option | Verdict |
|---|---|
| **WinFsp** (winfsp-rs, `winfsp` 0.13.2+winfsp-2.1) | **Chosen.** It is a kernel-mode filesystem driver plus a user-mode library, which is the direct analogue of what `fuse3` gives us on Linux: the filesystem logic stays in our process, the kernel does the path resolution. Broadest ecosystem (SSHFS-Win, SecureDS, and several commercial products use it). |
| **dokan-rust** | Rejected for now. Comparable user-mode approach, but the Rust bindings (`dokan`) expose a raw C callback surface that does not match the `EncryptedFs` async API as closely, and the licensing story for statically linking needs the same review WinFsp needs. Keeping it as the documented fallback. |
| **projfs** (Windows Projected File System) | Rejected: it is a *projection* layer for a placeholder file store, not a general filesystem. Wrong shape for a write-through encrypted FS. |
| **Native NTFS filter driver** | Rejected. That is a kernel project with driver signing requirements and an entirely different review surface. Not a first milestone. |

`winfsp-rs` is the binding used by the code in this repo.

## 2. Licensing checkpoint (the one real blocker)

rencfs is `MIT OR Apache-2.0`. WinFsp is distributed under a **custom license**
(the "WinFsp License"), which grants broad rights to use, copy and distribute,
and to link statically or dynamically with works of any licence, **provided the
WinFsp copyright notice and license text accompany the binary**.

Concretely, for a `cargo publish` of the `rencfs` crate this means:

- The `winfsp` crate is a *build-time* dependency on Windows and *links
  delay-load*, so a Linux/macOS user of `rencfs` does not download WinFsp at all.
  That keeps the licensing question on the Windows artifact only, which is the
  shape we want.
- The published Windows binary and its release artifacts must ship WinFsp's
  license text alongside `LICENSE-MIT` / `LICENSE-Apache-2.0`. The
  `[package.metadata.generate-rpm]` block is the right place to mirror that
  packaging rule for Windows installers.
- **Not verified here:** nobody has reviewed the WinFsp license text against a
  legal interpretation for this specific distribution model. That review is a
  prerequisite for merging a *shipping* Windows backend, and it is not something
  this research note can settle.

## 3. Dependency and build shape

Windows-only, so nothing changes for existing platforms:

```toml
[target.'cfg(target_os = "windows")'.dependencies]
winfsp = "0.13.2+winfsp-2.1"
```

`winfsp-rs` needs the WinFSP developer files (`winfsp/src/sys`, i.e. the headers
and import libraries) present on the *build host*. It links delay-load
(`winfsp_link_delayload`), which means:

- the build needs those files;
- the produced binary still starts when WinFsp is not installed, and fails at
  mount time instead. That is the behaviour we want, because `mount()` returns a
  normal `FsError` rather than crashing the process.

## 4. Architecture around `EncryptedFs`

`EncryptedFs` is platform neutral and stays exactly as it is. What Windows needs
is a bridge, and the bridge has two jobs.

**Path to inode.** WinFsp hands a user-mode filesystem *paths* (`\dir\file.ext`).
`EncryptedFs` speaks *inode + name* - the vocabulary FUSE exposes. On Linux the
kernel does that translation; on Windows we do it in user mode: split the path
on `\`, then walk from the root inode calling `find_by_name` per component. The
root inode is the FUSE root (`1`), so the two backends agree on what "the root"
means. `EncryptedFsWinFsp::resolve` in the new module is that walk.

**Async to sync.** Every `EncryptedFs` call is `async`; every WinFsp callback is
sync. The bridge is a multi-thread `tokio` runtime created inside
`MountPoint::mount`, with its `Handle` captured by the filesystem context; each
callback does `handle.block_on(...)`. Keeping the runtime creation inside
`mount()` means the `MountPoint` trait signature is unchanged and the Linux and
dummy backends are untouched. `EncryptedFs` is then shared behind an `Arc`,
because WinFsp may call back from several threads.

The mount itself runs the WinFsp dispatcher on its own thread
(`rencfs-winfsp`), so `MountHandle` still behaves as a future that the CLI can
await exactly as it does on Linux.

## 5. Operation mapping

WinFsp callback -> `EncryptedFs` method. This is the table the code implements,
and the thing to review first when the Windows build is wired up.

| WinFsp callback | `EncryptedFs` method | Notes |
|---|---|---|
| `open` | `resolve` + `get_attr` + `open` | Directories never take an `fh`; files do. |
| `create` | `create` | `allocation_size` is honoured with `set_len` when it exceeds the new file's size. |
| `get_security_by_name` | `resolve` + `get_attr` | Returns no security descriptor yet (see §6). |
| `get_file_info` | `get_attr` | Attribute struct converted in `file_attr_to_file_info`. |
| `set_file_size` | `set_len` | Truncate, same semantics as `O_TRUNC` on Linux. |
| `set_basic_info` | `set_attr` | `LastAccessTime` and `LastWriteTime` map to `with_atime` / `with_mtime`. |
| `read` / `write` | `read` / `write` | `write_to_eof` resolves the current size and appends. |
| `flush` / `cleanup` | `flush` / `release` | Mirrors the Linux `release` ordering. |
| `read_directory` | `read_dir` | Marker-resumed enumeration via `DirBuffer`. |
| `rename` | `rename` | Both paths resolved to inodes first. |
| `set_delete` | `remove_file` / `remove_dir` | Directory vs file chosen from the attribute. |
| `get_volume_info` | `get_attr` on the root | No quota concept; free space reported as unknown rather than invented. |
| `set_volume_label` | `get_volume_info` | rencfs stores no volume label. |

`FsError` is mapped to NTSTATUS in `fs_error_to_ntstatus` - the Windows
counterpart of the `Errno` mapping in `linux.rs`. That shared shape is the
argument for putting the backend here rather than in a separate crate: one core,
one error mapping per platform, nothing else platform specific.

## 6. Metadata decisions, and what the first milestone does not do

- **POSIX `uid`/`gid`/`perm` vs Windows ACLs.** rencfs stores POSIX bits; WinFsp
  wants a security descriptor. Translating one into the other is a design
  decision (and a security-sensitive one), so `get_security_by_name` currently
  reports "no descriptor" and lets WinFsp apply its default. **The POSIX
  permission bits are not enforced on Windows in this design.** That is stated
  here rather than papered over, because a reviewer scanning for "it just works"
  needs to see it.
- **Creation time.** WinFsp has a distinct `CreationTime`; `FileAttr` has one
  `ctime` (change time). They are not the same thing. The code reports `ctime`
  for both and does not pretend to have a separate creation column.
- **Hard links, symlinks, and reparse points.** Not in the first milestone. The
  Linux backend is already files-and-directories only, and WinFsp can express all
  three, so this is a genuine gap - just not the first one to close.
- **`nlink`.** Reported as-is; `FileInfo.hard_links` is documented by WinFsp as
  unimplemented and always 0.
- **Case sensitivity.** WinFsp volumes are case-insensitive by default. rencfs on
  Linux is case-sensitive. This is a behavioural difference that will surprise
  users and is not resolved by this research - it is recorded as an open
  question.

## 7. Build and smoke test plan (on a Windows host)

CI cannot run this: it needs a Windows agent, the WinFsp developer files, and a
mounted volume. The verification path is therefore manual, and it is the same
path the acceptance criteria require.

1. Install WinFsp (the MSI, so the service and driver are present), then the
   WinFsp developer files on the build host.
2. `cargo build --target x86_64-pc-windows-msvc` - the Windows module compiles
   for the first time here.
3. `cargo test` on Windows: the pure mapping functions (`resolve` path walking,
   `fs_error_to_ntstatus`, FILETIME conversion) are host-independent and can be
   unit tested without a mount.
4. Smoke test:
   ```
   rencfs mount X: --data-dir ./data
   echo hello > X:\hello.txt
   type X:\hello.txt
   mkdir X:\dir && copy X:\hello.txt X:\dir\copied.txt
   del X:\dir\copied.txt
   rmdir X:\dir
   umount X:
   ```
   Read, write, mkdir, copy, delete, rmdir. Anything else is not claimed.
5. Cross-check one behaviour that is easy to get wrong: create a file, unmount,
   mount again, and read it back. That proves the data round-trips through
   `EncryptedFs` rather than through a cache in the WinFsp layer.

## 8. Acceptance criteria for a truthful first implementation PR

A future PR may claim Windows support when **all** of these are true, and each
one is checkable by a reviewer:

- [ ] `cargo build` and `cargo test` pass on a Windows host with the WinFsp
      developer files installed, and the Linux build is unchanged.
- [ ] The smoke test in §7 passes, pasted as output, with the rencfs version.
- [ ] The POSIX-permission gap from §6 is stated in the PR body, not discovered
      by a user later.
- [ ] The WinFsp license text ships with the Windows artifact per §2.
- [ ] The `MountPoint` trait signature is unchanged and the Linux and dummy
      backends compile as before.
- [ ] No change to `EncryptedFs`, `Cipher`, or any key/wallet/signing path
      (those are out of scope for this bounty by its own rules).