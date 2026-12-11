use async_trait::async_trait;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use tracing::error;

use crate::crypto::Cipher;
use crate::encryptedfs::{FsError, FsResult, PasswordProvider};
use crate::mount;
use crate::mount::{MountHandleInner, MountPoint};

/// Windows mount backend (WinFsp target).
///
/// This is a **skeleton / milestone-1** implementation. It wires the existing
/// `EncryptedFs`-based `MountPoint`/`MountHandleInner` abstraction into a
/// Windows-specific module so `rencfs mount` reaches a clear, documented
/// error on Windows instead of silently exiting with a platform message.
///
/// The real WinFsp `FileSystemContext` bridge (callback dispatch, UTF-16 path
/// / inode translation, FILETIME conversion, `FsError` -> NTSTATUS mapping)
/// is intentionally deferred to a follow-up milestone once the backend /
/// licensing questions in `docs/readme/Windows.md` are agreed with the
/// maintainer.
///
/// See `docs/readme/Windows.md` for the backend recommendation
/// (WinFsp), the GPLv3-with-FOSS-Exception licensing checkpoint, the
/// operation-mapping table from the FUSE3 handlers in `src/mount/linux.rs`
/// to WinFsp callbacks, the Windows metadata decisions, and the milestone /
/// acceptance-criteria plan.
#[allow(clippy::struct_excessive_bools)]
#[allow(dead_code)]
pub struct MountPointImpl {
    mountpoint: PathBuf,
    data_dir: PathBuf,
    password_provider: Option<Box<dyn PasswordProvider>>,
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
        Self {
            mountpoint,
            data_dir,
            password_provider: Some(password_provider),
            cipher,
            allow_root,
            allow_other,
            read_only,
        }
    }

    async fn mount(mut self) -> FsResult<mount::MountHandle> {
        error!(
            "Windows (WinFsp) backend requested but not yet implemented; see docs/readme/Windows.md"
        );
        Err(FsError::Other(
            "Windows (WinFsp) backend not yet implemented. "
            "See docs/readme/Windows.md for the implementation plan and acceptance criteria.",
        ))
    }
}

pub(in crate::mount) struct MountHandleInnerImpl {}

impl Future for MountHandleInnerImpl {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl MountHandleInner for MountHandleInnerImpl {
    async fn unmount(mut self) -> io::Result<()> {
        Ok(())
    }
}
