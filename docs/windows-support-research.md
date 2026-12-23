# Windows support: implementation research

Research note for the native Windows path of rencfs. This is intentionally research, not a claim that rencfs mounts on Windows today.

## Recommended backend

WinFsp is the recommended Windows FUSE backend: it is the de-facto user-space filesystem for Windows, exposes the FUSE-compatible API through a kernel driver, and is packaged for the common toolchains. Alternatives considered and rejected for the first pass:

- **Dokany:** solid, but a different driver/API shape and heavier licensing conversation for a dual-licensed project.
- **WinFuse:** older, thinner API surface, slower maintenance.
- **Native CFUSE port:** most work, least reuse of upstream FUSE semantics.

## Licensing / attribution checkpoint

rencfs is `MIT OR Apache-2.0`. WinFsp itself is MIT-licensed (with a separate installer/license bundle), so linking against it does not force a GPL-style copyleft. The checkpoint to record before merging any WinFsp-dependent code: confirm the WinFsp version's license text and keep the attribution file updated; do not vendor the WinFsp driver binary into the repo, link or spawn it instead.

## Dependency and build shape

- Windows-only dependencies must be gated behind `#[cfg(windows)]` so the Unix build is unaffected.
- Use delay-load for the WinFsp DLL so the binary starts on machines without WinFsp installed and fails only when a mount is attempted.
- Keep the FUSE operation layer platform-agnostic; only the backend glue is Windows-specific.

## Proposed first slice

1. `#[cfg(windows)]` backend module with a WinFsp bridge implementing the existing operation traits.
2. A `rencfs-win` feature flag that pulls the WinFsp dependency only on Windows.
3. A smoke-test script that mounts a temp dir and lists it, skipped on non-Windows.

## Out of scope

Installer packaging, code-signing, and UNC-path handling are deferred until the bridge lands.