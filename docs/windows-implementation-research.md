# Windows support — implementation research

Research note for the Windows-support bounty. Scope: what it would take to mount a rencfs
encrypted directory on Windows **natively** (no WSL, no virtual disk), grounded in the current
source (`src/mount.rs`, `src/encryptedfs.rs`, `src/crypto/write.rs`, `Cargo.toml`).
This is research, not a claim that rencfs mounts on Windows today.

---

## 1. What the code does today

- **Core**: `EncryptedFs` (src/encryptedfs.rs) is inode-numbered (`ino: u64`), async (tokio),
  with encrypted file names (`SecretString`) and a metadata layer (WAL via `okaywal`,
  `atomic-write-file`, LRU caches: `AttrCacheProvider`, `DirEntryNameCacheProvider`,
  `DirEntryMetaCacheProvider`).
- **Crypto**: block-based, `BLOCK_SIZE = 256 KiB`, per-block nonce + AEAD tag (`ring`),
  streaming writer `RingCryptoWrite` implementing `Write + Seek` (`CryptoWriteSeek`) with an
  explicit `finish()` that flushes the final partial block.
- **Backend seam**: `MountPoint` trait (`new(...)` + `async fn mount()` -> `MountHandle`).
  `mount/linux.rs` implements it over FUSE; **every non-Linux target gets `mount/dummy.rs`**.
  A Windows backend is therefore a third implementation of the same trait — no changes to
  `EncryptedFs` are required for a first milestone.
- **Key management**: `argon2` KDF + `keyring` crate — the `keyring` crate already supports
  the Windows Credential Manager, so secret storage is free on Windows.

## 2. Mount strategy options

| Option | Verdict | Why |
|---|---|---|
| **WinFsp** (user-mode FS runtime, C API + Rust bindings crate) | **Recommended** | Mature, actively used (rclone, others), user-mode only, bindings exist |
| Dokan | Rejected | Older runtime, less maintained, similar licensing questions |
| Loop/SSH mount (rclone-style) | Rejected for milestone 1 | Adds a transport layer, worse latency, more failure modes |
| NT kernel driver | Rejected | Signing, kernel debugging, unacceptable risk surface |

### WinFsp licensing checkpoint (for an `MIT OR Apache-2.0` project)

The WinFsp **runtime** is dual-licensed GPL-2.0-or-later / commercial. The Rust bindings crate
is a separate artifact; verify its license at integration time (historically MIT/Apache).
The recommended posture that keeps rencfs MIT/Apache:

1. Treat WinFsp as an **external runtime component** loaded at process start
   (`LoadLibrary`-style), called through the bindings' C ABI — rencfs does not incorporate
   GPL-licensed source into its crate graph.
2. Do **not** statically link any GPL code into the rencfs binary.
3. Ship attribution + a link to WinFsp's license terms in `README`/`NOTICE`, and document the
   commercial-license option for distributors who need to avoid the runtime-copyleft question.

If the maintainer prefers zero copyleft discussion, the commercial WinFsp license removes it;
that is a business decision, not a technical one.

## 3. The async boundary (the real engineering risk)

WinFsp dispatches **synchronous C callbacks on its own thread pool**. `EncryptedFs` is
**async** (tokio). The mapping is therefore a blocking boundary:

- Create one shared `tokio::runtime::Handle` at mount time; each WinFsp callback enters it
  with `handle.block_on(...)` on the WinFsp worker thread.
- `EncryptedFs` state is already internally synchronized (`Mutex`/`RwLock` caches, WAL), so
  concurrent callbacks are safe provided the handle contexts (`ReadHandleContextOperation`,
  `WriteHandleContextOperation`) are per-file-handle and not shared across threads unsafely.
- **Flush ordering**: WinFsp can call `Write` then `Cleanup`/`Close` in any interleaving with
  other files. `finish()` must be called exactly once per write handle, on `Close`, and a
  `Cleanup` that arrives without `Close` must still flush (WinFsp guarantees `Cleanup` runs
  before handle destruction).

## 4. Callback → rencfs mapping (milestone 1)

| WinFsp callback | rencfs call | Notes |
|---|---|---|
| `Create`/`CreateOptions` | `EncryptedFs::create` (`CreateFileAttr`) | flags: non-existent → create; truncate |
| `Read` | read handle ctx op | block decrypt; WinFsp max read ≈ 64 KiB < 256 KiB block → cheap |
| `Write` | write handle ctx op (`CryptoWriteSeek`) | small/random writes are the perf cliff (see §7) |
| `GetFileInfo`/`SetFileInfo` | `FileAttr` / `SetFileAttr` | existing `From` conversions cover times/size |
| `GetDirEvidence`/`FindData` | `read_dir` (`DirectoryEntryIterator`) | names decrypt per entry; reuse name-cache LRU |
| `SetDelete`/`Cleanup` | remove path / `finish()` | see delete-on-close, §6 |
| `Flush` | no-op (WAL already durable) | |
| `GetVolumeInfo` | `len`/stats | |

## 5. Case-insensitivity (the silent correctness trap)

rencfs looks names up **exactly** (`find_by_name`, encrypted-name equality). Windows paths are
case-insensitive. Two honest options:

- **Normalize at the mount layer**: case-fold keys for lookup only when the mount is opened
  case-insensitively (default), rejecting true mixed-case collisions; or
- **Refuse** ambiguous names at create time.

Milestone 1 should do the former and document it; doing nothing silently breaks every
Explorer-driven workflow.

## 6. Windows semantics deliberately out of scope (milestone 1)

- ACLs/NTFS permissions → map only to the existing `read_only` mount flag; document.
- Alternate data streams, reparse points/symlinks, short (8.3) names, EA sets → unsupported.
- `DeleteOnClose`: WinFsp may delete on close; rencfs deletes via WAL ops — acceptable, but
  the window between close and delete must be atomic (the WAL already is).
- Rename: not present as a core `EncryptedFs` op in the surface reviewed; a first milestone
  should **not** fake it — return `ERROR_NOT_SUPPORTED` and note the WAL work required.

## 7. Performance cliff to document honestly

Writes are encrypted in **256 KiB blocks with a per-block nonce/tag**. Windows workloads
(Explorer thumbnailing, editors, AV scans) issue many small random writes. Each partial-block
write currently entails decrypt-modify-encrypt of the containing block plus WAL traffic.
Expect usable-but-slow first implementation; mitigations (write-back cache, block-size
tuning) are post-milestone and must be measured with the existing `criterion` benches, not
guaranteed in research.

## 8. Build shape

```toml
[target.'cfg(windows)'.dependencies]
winfsp = "<bindings crate, license verified at integration>"

[features]
windows-backend = []
```

- `src/mount.rs`: `#[cfg(target_os = "windows")] mod windows;` replacing the dummy import.
- Missing WinFsp runtime at mount time → clear user-facing error ("install WinFsp") instead
  of a panic; check at `MountPoint::new`, not inside a callback.
- CI: `windows-latest` runner with WinFsp installed; run the smoke test below.

## 9. PoC scope + manual smoke test

PoC = mount a drive letter, survive the round trip:

1. `rencfs -m X: -d <data_dir>` mounts via WinFsp.
2. Create `hello.txt`, write 1 MiB (4 blocks), read back, compare hashes.
3. Delete it; verify WAL clean; unmount; remount; verify persistence.
4. Kill the process mid-write; remount; verify no corrupt visible state (WAL replay).

Acceptance criteria for a truthful first implementation PR: all four pass on a clean Windows
host with WinFsp installed; no claim of full NTFS parity anywhere in user-facing strings.

## 10. Effort estimate

Rough: backend skeleton + mapping (1 week), case handling + delete semantics (3–5 days),
smoke test + CI (2–3 days), docs/attribution (1 day). The async boundary and the
partial-block write path are the two places a first PR will bleed time.
