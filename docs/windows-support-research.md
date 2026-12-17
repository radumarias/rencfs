# Windows Support Research

**Issue:** #3 — “research implementation for Windows”  
**Scope:** Plan a first Windows mount backend for `rencfs`, using the existing `EncryptedFs` core. This document is a design proposal, not a claim that the Windows backend has been implemented.

## 1. WinFsp backend and alternatives

**Recommendation: use WinFsp for the first Windows backend.** WinFsp provides a user-mode file-system framework for Windows and exposes the callbacks needed to adapt a filesystem implementation such as `EncryptedFs`. It is the closest fit for a conventional mounted drive and keeps filesystem-specific logic out of the encryption core.

Alternatives considered:

- **Dokany** is also a user-mode filesystem framework. It is a viable alternative, but would require a separate API and callback adapter. Do not support both frameworks in the first implementation; choose one to keep the initial backend and test surface small.
- **Projected File System (ProjFS)** is intended for projected/on-demand content scenarios, not as a general-purpose replacement for a conventional mounted filesystem. It is not a good fit for the first `rencfs` mount backend.

Keep the Windows-specific code behind the existing mount boundary. The backend should translate WinFsp requests to `EncryptedFs` operations; it should not implement encryption or backing-store behavior itself.

## 2. WinFsp license and attribution check

`rencfs` declares `MIT OR Apache-2.0`. Before merging a WinFsp dependency or distributing a Windows binary, review the licenses of **both** the selected Rust binding crate and the WinFsp runtime/SDK version it uses.

WinFsp is distributed under GPLv3 with a special exception for use with non-GPL software. Verify the exact exception text and scope for the version being targeted; do not assume that the binding crate’s license also covers WinFsp itself. Record the versions and retain the applicable copyright, license, and exception notices in the repository’s third-party notices or other appropriate distribution materials. Check whether the planned distribution includes WinFsp binaries or only relies on a separately installed WinFsp runtime.

Before implementation, run the repository’s dependency/license checks (for example, `cargo metadata` and the project’s chosen license auditing tool) against the pinned dependency graph. If the exception does not clearly cover the intended use or distribution model, obtain a licensing review before shipping. This section is a review requirement, not legal advice.

## 3. Windows-only dependency and delay-load configuration

Declare the WinFsp binding as a Windows-target dependency so non-Windows builds do not compile or link Windows-specific code:

```toml
[target.'cfg(windows)'.dependencies]
# Pin the binding version only after its API, license, and linking requirements
# have been reviewed.
winfsp = { version = "<reviewed-version>", optional = true }

[features]
windows-backend = ["dep:winfsp"]
```

The crate name and version above must match the binding selected during implementation. Gate the Windows module and its entry points with `#[cfg(windows)]` (and the feature if the backend is optional). Keep `build.rs` free of unconditional Windows SDK or WinFsp requirements so Linux and macOS builds remain unaffected.

If the selected binding directly imports the WinFsp user-mode DLL, consider MSVC delay-loading that DLL so the executable can start without WinFsp installed. This is a deployment choice, not a substitute for detecting an unavailable runtime when the backend is used. The DLL name must match the target architecture and the installed WinFsp distribution.

An illustrative `build.rs` pattern for a direct MSVC import is:

```rust
fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let dll = match target_arch.as_str() {
        "x86_64" => "winfsp-x64.dll",
        "x86" => "winfsp-x86.dll",
        "aarch64" => "winfsp-a64.dll",
        _ => return,
    };

    println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
    println!("cargo:rustc-link-lib=delayimp");
}
```

This is applicable only if the chosen binding uses a direct import-library link and the final executable receives these linker arguments. Confirm the DLL names, import-library requirements, and Cargo target behavior for the selected binding. Do not apply MSVC delay-load flags to GNU targets; if GNU support is required, use the binding’s supported dynamic-loading mechanism or document that delay-loading is MSVC-only. Delay-load the user-mode DLL only, not the WinFsp driver.

## 4. Proposed `src/mount/windows.rs` architecture

Add `src/mount/windows.rs` and expose it from `src/mount.rs` under `#[cfg(windows)]`. Keep the existing Linux and dummy backends unchanged.

The Windows module should own the platform adapter and mount lifecycle:

- Construct or receive an `EncryptedFs` instance, then provide a WinFsp filesystem implementation whose callback context refers to that instance.
- Translate WinFsp paths, metadata, flags, and status codes at the adapter boundary.
- Delegate filesystem operations to `EncryptedFs`; do not duplicate encryption, key handling, or backing-store logic in callbacks.
- Implement mount startup, mount-point selection, runtime availability checks, and orderly unmount/shutdown in the Windows module.
- Ensure callback state is safe for WinFsp’s concurrency model. Use the synchronization already provided by `EncryptedFs` where possible; do not add a global mutable filesystem instance.
- Keep WinFsp types and Windows-specific error handling out of the cross-platform core.

The implementation should first inspect the actual `EncryptedFs` API and map callbacks to its existing operations. If a required operation is not supported by `EncryptedFs`, report that limitation explicitly rather than silently emulating it in the adapter.

## 5. WinFsp callback-to-`EncryptedFs` operation mapping

Use the selected binding’s callback names and signatures; the mapping below describes responsibilities rather than prescribing a particular Rust API.

| WinFsp request | `EncryptedFs` responsibility | Adapter behavior |
|---|---|---|
| Create/open | Resolve or create a file or directory and establish an open handle | Convert the Windows path and create/open flags; retain per-open context as required |
| Read | Read file contents at an offset | Return the requested bytes and the actual byte count |
| Write | Write bytes at an offset | Pass write flags and offset through where supported; return the actual byte count |
| Get file information | Retrieve file type, size, timestamps, and attributes | Convert core metadata to Windows file information |
| Directory enumeration | List children of a directory | Convert names and metadata; honor the enumeration pattern and restart/continuation state |
| Set file information | Apply supported size, rename, or attribute changes | Delegate each supported change; return an appropriate unsupported or access error for the rest |
| Flush | Flush file or filesystem state if the core exposes this operation | Preserve durability semantics; do not claim stronger guarantees than the core provides |
| Cleanup/close | Release per-open state and complete deferred cleanup | Match WinFsp handle-lifetime semantics; avoid deleting a file merely because an individual handle closes |
| Volume information | Report volume label and supported filesystem properties | Return conservative values consistent with `EncryptedFs` |
| Security operations | Provide or update security information if supported | Use an explicit, documented policy; do not fabricate ACL support |

Translate core errors to appropriate Windows/WinFsp status codes in one place. In particular, distinguish missing paths, existing paths, access denied, invalid names or parameters, and unsupported operations. Add tests for these translations and for Windows path normalization.

## 6. Windows metadata and NTFS features for Milestone 1

Milestone 1 should expose a small, honest metadata surface. Map the metadata already represented by `EncryptedFs` and define consistent defaults for fields it does not represent.

At minimum, define and test behavior for:

- Windows UTF-16 names and conversion to the core’s path representation.
- Path separators, drive/mount-root handling, and case behavior. Windows lookup is commonly case-insensitive; do not promise case-sensitive semantics unless the core and mount configuration can enforce them consistently.
- File versus directory type, logical file size, timestamps supported by the core, and basic attributes such as directory and read-only where they can be represented.
- Allocation size and other Windows-only fields that have no core equivalent. Report conservative values rather than implying unsupported storage behavior.
- A documented security-descriptor policy compatible with the first milestone. If the core does not model ACLs, do not claim per-file ACL preservation or enforcement.

Explicitly out of scope for Milestone 1 unless `EncryptedFs` already supports them end to end:

- Alternate data streams.
- Reparse points, symbolic links, and junctions.
- Hard links.
- Extended attributes.
- NTFS ACL preservation and arbitrary security-descriptor updates.
- Sparse files, compression, deduplication, and NTFS encryption.
- File IDs or other NTFS identity guarantees not provided by the core.

For each unsupported operation, return a defined unsupported or access status instead of reporting success without performing the requested change. Document the limitations for users.

## 7. Build, CI, and manual smoke test

**Build and CI plan:**

1. Keep the existing non-Windows test and build jobs unchanged; verify the Windows dependency is not built on non-Windows targets.
2. Add a Windows CI job using a supported Rust stable toolchain and the MSVC target.
3. Install the WinFsp development files required by the selected binding when the job links against WinFsp. If the implementation uses dynamic loading and can compile without the SDK, still test the runtime-present path separately.
4. Run formatting, linting, unit tests, and a Windows compile/test job. Include tests for path conversion, metadata conversion, error mapping, and unsupported operations.
5. Pin or otherwise control the WinFsp version used by CI so changes in the SDK/runtime do not silently change the test environment.

**Manual smoke test on a Windows machine with WinFsp installed:**

1. Build and start `rencfs` with a temporary encrypted backing store and a test mount point.
2. Confirm the mount is visible in Windows and that startup reports a useful error if the WinFsp runtime is unavailable.
3. Create a directory and file through the mounted volume; write data, close the file, reopen it, and verify the contents.
4. Verify the backing store contains encrypted data rather than the written plaintext.
5. Rename and delete a file, enumerate the directory, and check the supported metadata and timestamps.
6. Unmount cleanly, remount the same backing store, and confirm the file contents persist.
7. Exercise at least one unsupported feature and confirm it fails clearly rather than appearing to succeed.

## 8. Acceptance criteria for the first implementation PR

The first Windows implementation PR is acceptable when it:

- Adds a Windows-only WinFsp backend under `src/mount/windows.rs`, integrated through the existing mount boundary without changing Linux behavior.
- Documents the selected binding and WinFsp versions, their license/attribution requirements, and the runtime installation requirement.
- Builds on the supported Windows MSVC CI target and leaves non-Windows builds and tests passing.
- Routes supported file operations through `EncryptedFs`; contains no duplicate encryption or backing-store implementation.
- Implements and tests the initial operation mapping, path/metadata conversion, and Windows error translation.
- Defines the Milestone 1 metadata and unsupported-feature behavior, returning clear errors for unsupported operations.
- Passes the documented manual smoke test, including encrypted persistence across unmount/remount.
- Handles mount failure and unmount/shutdown cleanly, including a useful diagnostic when WinFsp is unavailable.