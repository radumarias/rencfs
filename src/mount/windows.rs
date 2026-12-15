//! Windows mount point: research skeleton for the WinFsp adapter.
//!
//! This module intentionally does **not** pretend to mount anything yet.
//! Today Windows falls through to `dummy.rs`, whose only feedback is
//! `FsError::Other("Dummy implementation")`. This file gives Windows its
//! own `MountPoint` implementation so that:
//!
//! 1. mountpoint validation rules that are specific to Windows (drive
//!    letter vs. directory mountpoint, UNC paths, overlap with the data
//!    directory) live in one tested place, and
//! 2. the remaining work is a single, well-scoped step: replace the
//!    `Err(..)` in `mount()` with a WinFsp file-system host that forwards
//!    callbacks to `crate::encryptedfs::EncryptedFs` (see
//!    `docs/windows-implementation-plan.md`).
//!
//! Nothing here depends on a Windows-only crate yet, so adding the
//! WinFsp dependency later is a `Cargo.toml` change scoped with
//! `[target.'cfg(windows)'.dependencies]`, mirroring how `fuse3` is
//! already scoped to Linux.

use async_trait::async_trait;
use std::future::Future;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tracing::error;

use crate::crypto::Cipher;
use crate::encryptedfs::{FsError, FsResult, PasswordProvider};
use crate::mount;
use crate::mount::{MountHandleInner, MountPoint};

/// How a Windows mountpoint will be exposed once WinFsp is wired up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountpointKind {
    /// e.g. `R:` or `R:\` -- WinFsp creates a drive letter.
    DriveLetter,
    /// e.g. `C:\Users\me\rencfs-mount` -- must be an existing empty
    /// directory on an NTFS volume (WinFsp requirement).
    Directory,
}

fn is_drive_letter_mountpoint(path: &Path) -> bool {
    let mut components = path.components();
    match components.next() {
        Some(Component::Prefix(prefix)) => {
            let raw = prefix.as_os_str().to_string_lossy();
            // Accept exactly "X:" as the prefix; a trailing root
            // component ("X:\\") is handled by the caller.
            raw.len() == 2 && raw.as_bytes()[1] == b':'
        }
        _ => false,
    }
}

/// Case-insensitive prefix check, because Windows paths are
/// case-insensitive: `C:\Data` and `c:\data\sub` overlap.
fn path_is_within(child: &Path, parent: &Path) -> bool {
    let child_parts: Vec<String> = child
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    let parent_parts: Vec<String> = parent
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    child_parts.len() >= parent_parts.len()
        && child_parts[..parent_parts.len()] == parent_parts[..]
}

/// Validate a Windows mountpoint before any WinFsp call is attempted.
///
/// Returns the kind of mountpoint, or a human-readable reason the
/// mountpoint can never work. Pure function: no filesystem access, so
/// it is unit-testable without a Windows machine or WinFsp installed.
pub fn validate_mountpoint(mountpoint: &Path, data_dir: &Path) -> Result<MountpointKind, String> {
    let text = mountpoint.to_string_lossy();
    if text.trim().is_empty() {
        return Err("mountpoint must not be empty".to_string());
    }
    if text.starts_with("\\\\") {
        return Err(
            "UNC mountpoints (\\\\server\\share) are not supported; use a drive letter or a local directory"
                .to_string(),
        );
    }
    if !mountpoint.is_absolute() {
        return Err(format!(
            "mountpoint {text:?} must be absolute (a drive letter like R: or a full path)"
        ));
    }
    if path_is_within(mountpoint, data_dir) || path_is_within(data_dir, mountpoint) {
        return Err(format!(
            "mountpoint {text:?} must not overlap the data directory {data_dir:?}"
        ));
    }
    let rest: Vec<_> = mountpoint
        .components()
        .filter(|c| !matches!(c, Component::Prefix(_) | Component::RootDir))
        .collect();
    if is_drive_letter_mountpoint(mountpoint) && rest.is_empty() {
        Ok(MountpointKind::DriveLetter)
    } else {
        Ok(MountpointKind::Directory)
    }
}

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

    async fn mount(self) -> FsResult<mount::MountHandle> {
        // Validate first so users on Windows get an actionable error
        // about their mountpoint instead of a generic dummy message,
        // even before the WinFsp host exists.
        match validate_mountpoint(&self.mountpoint, &self.data_dir) {
            Ok(kind) => {
                error!(
                    "Windows mounting is not implemented yet: mountpoint {:?} ({kind:?}) is valid", self.mountpoint
                );
                error!("but the WinFsp adapter still needs to be wired to EncryptedFs");
            }
            Err(reason) => {
                error!("invalid Windows mountpoint: {reason}");
            }
        }
        Err(FsError::Other(
            "Windows mounting is not implemented yet (WinFsp adapter pending); see docs/windows-implementation-plan.md",
        ))
    }
}

pub(in crate::mount) struct MountHandleInnerImpl {}

impl Future for MountHandleInnerImpl {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        error!("Windows mount handle polled before WinFsp adapter exists");
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letter_mountpoint_is_accepted() {
        assert_eq!(
            validate_mountpoint(Path::new(r"R:\"), Path::new(r"C:\rencfs-data")),
            Ok(MountpointKind::DriveLetter)
        );
    }

    #[test]
    fn directory_mountpoint_is_accepted() {
        assert_eq!(
            validate_mountpoint(
                Path::new(r"C:\Users\me\rencfs-mount"),
                Path::new(r"C:\rencfs-data")
            ),
            Ok(MountpointKind::Directory)
        );
    }

    #[test]
    fn relative_and_unc_mountpoints_are_rejected() {
        assert!(validate_mountpoint(Path::new("relative"), Path::new(r"C:\data")).is_err());
        assert!(
            validate_mountpoint(Path::new(r"\\server\share"), Path::new(r"C:\data")).is_err()
        );
    }

    #[test]
    fn overlapping_mountpoint_and_data_dir_are_rejected_case_insensitively() {
        assert!(validate_mountpoint(
            Path::new(r"c:\DATA\mount"),
            Path::new(r"C:\data")
        )
        .is_err());
        assert!(validate_mountpoint(Path::new(r"C:\data"), Path::new(r"C:\data\inner")).is_err());
    }
}

#[async_trait]
impl MountHandleInner for MountHandleInnerImpl {
    async fn unmount(mut self) -> io::Result<()> {
        // Nothing was mounted yet, so there is nothing to release.
        // The WinFsp host handle will be stopped here once it exists.
        Ok(())
    }
}
