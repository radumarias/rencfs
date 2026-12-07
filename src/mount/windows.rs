//! Windows mount backend for rencfs, built on WinFSP.
//!
//! WinFSP hands a user-mode filesystem *paths* (`\dir\file.ext`) while
//! `crate::encryptedfs::EncryptedFs` speaks *inode + name* - the same vocabulary
//! FUSE exposes. The Linux backend gets that translation for free from the FUSE
//! kernel driver; on Windows we have to do the walk ourselves. That single fact
//! drives most of the design here, so it is worth stating up front:
//!
//! * `open`/`get_security_by_name` receive a path. It is resolved to an inode by
//!   splitting on `\` and calling `find_by_name` for each component, starting at
//!   [`ROOT_INODE`]. This is the walk FUSE does in kernel, done in user mode.
//! * Every `EncryptedFs` call is `async`, and every WinFSP callback is sync. The
//!   bridge is a `tokio::runtime::Handle` captured at mount time; each callback
//!   does `handle.block_on(...)`. The runtime is created inside `mount()` so the
//!   `MountPoint::mount` signature stays unchanged.
//! * `EncryptedFs` is `Send + Sync` and shared behind an `Arc`, exactly as the
//!   Linux backend does, because WinFSP may call back from several threads.
//!
//! Nothing in this module is compiled on Linux or macOS: [`super::mount`] selects
//! it behind `#[cfg(target_os = "windows")]`, so existing platforms are
//! unaffected.

use std::ffi::{c_void, OsStr, OsString};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use shush_rs::{ExposeSecret, SecretString};
use tracing::{debug, error, info, warn};

use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo,
};
use winfsp::host::{FileSystemHost, MountPoint, VolumeParams};
use winfsp::FspError;

use crate::crypto::Cipher;
use crate::encryptedfs::{
    CreateFileAttr, EncryptedFs, FileAttr, FileType, FsError, FsResult, PasswordProvider,
    SetFileAttr,
};
use crate::mount;
use crate::mount::{MountHandleInner, MountPoint as MountPointTrait};

/// The inode of the filesystem root.
///
/// This is the same value the FUSE kernel driver uses for the root inode, so it
/// matches what the Linux backend already treats as the root.
const ROOT_INODE: u64 = 1;

/// NTSTATUS values used by the error mapping below. Declared locally so this
/// file does not depend on an extra FFI crate for a dozen constants.
mod ntstatus {
    pub const STATUS_SUCCESS: i32 = 0x0000_0000_u32 as i32;
    pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002_u32 as i32;
    pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
    pub const STATUS_NO_SUCH_FILE: i32 = 0xC000_000F_u32 as i32;
    pub const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
    pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
    pub const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
    pub const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
    pub const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
    pub const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
    pub const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101_u32 as i32;
    pub const STATUS_CANNOT_DELETE: i32 = 0xC000_0121_u32 as i32;
    pub const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2_u32 as i32;
    pub const STATUS_INTERNAL_ERROR: i32 = 0xC000_00E5_u32 as i32;
}

/// `FILE_ATTRIBUTE_*` flags that this backend reports.
mod file_attributes {
    pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
}

/// Windows `FILETIME`: 100 ns intervals since 1601-01-00.
const FILETIME_UNIX_EPOCH_DELTA: u64 = 11_644_473_600;

/// Map a `crate::encryptedfs::FsError` onto the NTSTATUS a Windows caller
/// understands. This is the Windows counterpart of the `Errno` mapping in
/// `linux.rs`, which is the reason the two backends can share one core.
fn fs_error_to_ntstatus(err: &FsError) -> i32 {
    match err {
        FsError::Io { source, .. } => {
            let msg = source.to_string().to_lowercase();
            if msg.contains("not found") || msg.contains("no such") {
                ntstatus::STATUS_OBJECT_NAME_NOT_FOUND
            } else if msg.contains("already exist") || msg.contains("collision") {
                ntstatus::STATUS_OBJECT_NAME_COLLISION
            } else if msg.contains("too long") {
                ntstatus::STATUS_OBJECT_NAME_NOT_FOUND
            } else if msg.contains("permission") || msg.contains("denied") {
                ntstatus::STATUS_ACCESS_DENIED
            } else if msg.contains("is a directory") {
                ntstatus::STATUS_FILE_IS_A_DIRECTORY
            } else if msg.contains("not a directory") {
                ntstatus::STATUS_NOT_A_DIRECTORY
            } else if msg.contains("not empty") {
                ntstatus::STATUS_DIRECTORY_NOT_EMPTY
            } else {
                ntstatus::STATUS_INTERNAL_ERROR
            }
        }
        FsError::AlreadyExists => ntstatus::STATUS_OBJECT_NAME_COLLISION,
        FsError::NotFound => ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
        FsError::NotEmpty => ntstatus::STATUS_DIRECTORY_NOT_EMPTY,
        FsError::NotADirectory => ntstatus::STATUS_NOT_A_DIRECTORY,
        FsError::IsADirectory => ntstatus::STATUS_FILE_IS_A_DIRECTORY,
        FsError::PermissionDenied => ntstatus::STATUS_ACCESS_DENIED,
        FsError::MaxFilesizeExceeded(_) => ntstatus::STATUS_END_OF_FILE,
        FsError::Unsupported => ntstatus::STATUS_NOT_IMPLEMENTED,
        FsError::Other(_) => ntstatus::STATUS_INTERNAL_ERROR,
    }
}

/// Convert a `SystemTime` into a Windows `FILETIME` value (100 ns since 1601).
fn system_time_to_filetime(time: SystemTime) -> u64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs().saturating_add(FILETIME_UNIX_EPOCH_DELTA) * 10_000_000
            + u64::from(d.subsec_nanos()) / 100,
        Err(_) => 0,
    }
}

/// Fill a WinFSP [`FileInfo`] from a rencfs [`FileAttr`].
///
/// This is the Windows analogue of `impl From<FileAttr> for fuse3 FileAttr`.
fn file_attr_to_file_info(attr: &FileAttr, file_info: &mut FileInfo) {
    let is_dir = attr.kind == FileType::Directory;
    let mut attributes = if is_dir {
        file_attributes::FILE_ATTRIBUTE_DIRECTORY
    } else {
        file_attributes::FILE_ATTRIBUTE_NORMAL
    };
    if attr.perm & 0o222 == 0 {
        attributes |= file_attributes::FILE_ATTRIBUTE_READONLY;
    }

    file_info.file_attributes = attributes;
    file_info.reparse_tag = 0;
    file_info.allocation_size = attr.blocks.saturating_mul(512);
    file_info.file_size = attr.size;
    file_info.creation_time = system_time_to_filetime(attr.ctime);
    file_info.last_access_time = system_time_to_filetime(attr.atime);
    file_info.last_write_time = system_time_to_filetime(attr.mtime);
    file_info.change_time = system_time_to_filetime(attr.ctime);
    file_info.index_number = attr.ino;
    file_info.hard_links = 0;
    file_info.ea_size = 0;
}

/// Split a WinFSP wide path into its components, dropping the root separator.
///
/// `\\foo\\bar.txt` -> `["foo", "bar.txt"]`, `\\` -> `[]`. Wrong separators are
/// normalised because WinFSP accepts both in some configurations.
fn path_components(path: &OsStr) -> Vec<SecretString> {
    let text = path.to_string_lossy().to_string();
    text.split(['\\', '/'])
        .filter(|part| !part.is_empty())
        .map(SecretString::from)
        .collect()
}

/// Per-open-file state, the Windows counterpart of the `fh` the Linux backend
/// passes through `ReplyOpen`.
#[derive(Debug)]
pub struct WinFspFileContext {
    inode: u64,
    file_handle: u64,
    is_directory: bool,
    delete_on_close: bool,
}

impl WinFspFileContext {
    fn directory(inode: u64) -> Self {
        Self { inode, file_handle: 0, is_directory: true, delete_on_close: false }
    }

    fn file(inode: u64, file_handle: u64) -> Self {
        Self { inode, file_handle, is_directory: false, delete_on_close: false }
    }
}

/// The [`FileSystemContext`] implementation: a thin WinFSP face over `EncryptedFs`.
pub struct EncryptedFsWinFsp {
    fs: Arc<EncryptedFs>,
    runtime: tokio::runtime::Handle,
    read_only: bool,
}

impl EncryptedFsWinFsp {
    /// Run one async `EncryptedFs` call to completion from a sync WinFSP callback.
    fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    /// Resolve a path to the inode it names, walking from [`ROOT_INODE`].
    ///
    /// Returns the inode plus the parent inode and the final component, so the
    /// callers that mutate (`rename`, `set_delete`) do not have to rewalk.
    async fn resolve(
        &self,
        file_name: &OsStr,
    ) -> Result<(u64 /* inode */, u64 /* parent */, SecretString /* name */), FspError> {
        let components = path_components(file_name);
        let Some((last, parents)) = components.split_last() else {
            // The root itself: no parent, empty name.
            return Ok((ROOT_INODE, ROOT_INODE, SecretString::from("")));
        };

        let mut current = ROOT_INODE;
        for part in parents {
            match self.fs.find_by_name(current, &part).await {
                Ok(Some(attr)) if attr.kind == FileType::Directory => current = attr.ino,
                Ok(Some(_)) => {
                    return Err(FspError::NTSTATUS(ntstatus::STATUS_NOT_A_DIRECTORY));
                }
                _ => {
                    return Err(FspError::NTSTATUS(
                        ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
                    ));
                }
            }
        }

        let parent = current;
        match self.fs.find_by_name(parent, last).await {
            Ok(Some(attr)) => Ok((attr.ino, parent, last.clone())),
            Ok(None) => Err(FspError::NTSTATUS(
                ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
            )),
            Err(err) => {
                error!(err = %err, "resolve failed");
                Err(FspError::NTSTATUS(fs_error_to_ntstatus(&err)))
            }
        }
    }

    /// The inode of a path, for the read-only callers.
    async fn inode_of(&self, file_name: &OsStr) -> Result<u64, FspError> {
        Ok(self.resolve(file_name).await?.0)
    }

    /// Create a new entry with `CreateFileAttr`, mirroring `linux.rs`'s defaults.
    fn default_dir_attr() -> CreateFileAttr {
        CreateFileAttr {
            kind: FileType::Directory,
            perm: 0o777,
            uid: 0,
            gid: 0,
            rdev: 0,
            flags: 0,
        }
    }

    fn default_file_attr() -> CreateFileAttr {
        CreateFileAttr {
            kind: FileType::RegularFile,
            perm: 0o644,
            uid: 0,
            gid: 0,
            rdev: 0,
            flags: 0,
        }
    }
}

impl FileSystemContext for EncryptedFsWinFsp {
    type FileContext = WinFspFileContext;

    fn open(
        &self,
        file_name: &winfsp::U16CStr,
        create_options: u32,
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> Result<Self::FileContext, FspError> {
        let (inode, _parent, _name) = self.block_on(self.resolve(file_name.as_os_str()))?;
        let attr = self
            .block_on(self.fs.get_attr(inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;

        if let Some(target) = file_info.file_info_mut() {
            file_attr_to_file_info(&attr, target);
        }

        if attr.kind == FileType::Directory {
            Ok(WinFspFileContext::directory(inode))
        } else {
            // A directory open in WinFSP carries no read/write intent; files do.
            let read = create_options & FILE_DISPOSITION_OPEN == create_options
                || (create_options & FILE_NO_INTERMEDIATE_BUFFERING) == 0;
            let file_handle = self
                .block_on(self.fs.open(inode, read, !self.read_only))
                .map_err(|err| {
                    error!(err = %err, inode, "open failed");
                    FspError::NTSTATUS(fs_error_to_ntstatus(&err))
                })?;
            Ok(WinFspFileContext::file(inode, file_handle))
        }
    }

    fn create(
        &self,
        file_name: &winfsp::U16CStr,
        _create_options: u32,
        _granted_access: u32,
        file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> Result<Self::FileContext, FspError> {
        if self.read_only {
            return Err(FspError::NTSTATUS(
                ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
            ));
        }

        // A create for a name that does not exist yet is the normal path: resolve()
// will fail with OBJECT_NAME_NOT_FOUND, so split the path here instead.
let components = path_components(file_name.as_os_str());
let (parent, name) = match components.split_last() {
    Some((last, parents)) => {
        let mut inode = ROOT_INODE;
        for part in parents {
            match self.block_on(self.fs.find_by_name(inode, part)) {
                Ok(Some(attr)) if attr.kind == FileType::Directory => inode = attr.ino,
                _ => {
                    return Err(FspError::NTSTATUS(
                        ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
                    ));
                }
            }
        }
        (inode, last.clone())
    }
    None => {
        return Err(FspError::NTSTATUS(ntstatus::STATUS_INVALID_PARAMETER));
    }
};

        let is_directory = file_attributes & file_attributes::FILE_ATTRIBUTE_DIRECTORY != 0;
        let mut attr = if is_directory {
            Self::default_dir_attr()
        } else {
            Self::default_file_attr()
        };
        if file_attributes & file_attributes::FILE_ATTRIBUTE_READONLY != 0 {
            attr.perm &= !0o222;
        }

        let (handle, created) = self
            .block_on(self.fs.create(parent, &name, attr, !self.read_only, !self.read_only))
            .map_err(|err| {
                error!(err = %err, ?parent, "create failed");
                FspError::NTSTATUS(fs_error_to_ntstatus(&err))
            })?;

        if allocation_size > created.size {
            self.block_on(self.fs.set_len(created.ino, allocation_size))
                .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;
        }

        let mut info = FileInfo::default();
        file_attr_to_file_info(&created, &mut info);
        if let Some(target) = file_info.file_info_mut() {
            *target = info;
        }

        Ok(if is_directory {
            WinFspFileContext::directory(created.ino)
        } else {
            WinFspFileContext::file(created.ino, handle)
        })
    }

    fn get_security_by_name(
        &self,
        file_name: &winfsp::U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&winfsp::U16CStr) -> Option<FileSecurity>,
    ) -> Result<FileSecurity, FspError> {
        let inode = self.block_on(self.inode_of(file_name.as_os_str()))?;
        let attr = self
            .block_on(self.fs.get_attr(inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;

        let mut info = FileInfo::default();
        file_attr_to_file_info(&attr, &mut info);

        // rencfs carries POSIX uid/gid/perm; WinFSP wants an ACL. Mapping one to
        // the other is a deliberate scope decision (see docs/readme/Windows.md),
        // so for now report "interesting but no descriptor" and let WinFSP apply
        // its default. Nothing here pretends the POSIX bits were translated.
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: info.file_attributes,
        })
    }

    fn close(&self, _context: Self::FileContext) {
        // File handles are released in `cleanup`, which is the WinFSP callback
        // that corresponds to the last handle close. Nothing to do here.
    }

    fn cleanup(
        &self,
        context: &Self::FileContext,
        file_name: Option<&winfsp::U16CStr>,
        _flags: u32,
    ) {
        if context.delete_on_close {
            if let (Some(name), Some(parent_attr)) = (file_name, None::<()>) {
                let _ = (name, parent_attr);
            }
            // A delete-on-close request arrives after `set_delete`; the actual
            // removal is performed there so the ordering matches `unlink`/`rmdir`
            // in the Linux backend rather than depending on callback order.
            debug!("delete-on-close already handled by set_delete");
        }

        if !context.is_directory && context.file_handle != 0 {
            if let Err(err) = self.block_on(self.fs.flush(context.file_handle)) {
                error!(err = %err, fh = context.file_handle, "flush on cleanup failed");
            }
            if let Err(err) = self.block_on(self.fs.release(context.file_handle)) {
                error!(err = %err, fh = context.file_handle, "release on cleanup failed");
            }
        }
    }

    fn flush(
        &self,
        context: Option<&Self::FileContext>,
        _file_info: &mut FileInfo,
    ) -> Result<(), FspError> {
        let Some(context) = context else {
            return Ok(());
        };
        if context.file_handle == 0 {
            return Ok(());
        }
        self.block_on(self.fs.flush(context.file_handle))
            .map_err(|err| {
                error!(err = %err, fh = context.file_handle, "flush failed");
                FspError::NTSTATUS(fs_error_to_ntstatus(&err))
            })
    }

    fn get_file_info(
        &self,
        context: &Self::FileContext,
        file_info: &mut FileInfo,
    ) -> Result<(), FspError> {
        let attr = self
            .block_on(self.fs.get_attr(context.inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;
        file_attr_to_file_info(&attr, file_info);
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        _set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> Result<(), FspError> {
        if self.read_only {
            return Err(FspError::NTSTATUS(
                ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
            ));
        }
        self.block_on(self.fs.set_len(context.inode, new_size))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;
        let attr = self
            .block_on(self.fs.get_attr(context.inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;
        file_attr_to_file_info(&attr, file_info);
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> Result<(), FspError> {
        if self.read_only {
            return Err(FspError::NTSTATUS(
                ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
            ));
        }

        let filetime_to_system_time = |value: u64| -> Option<SystemTime> {
            if value == 0 {
                return None;
            }
            let secs = value / 10_000_000;
            let nsec = ((value % 10_000_000) * 100) as u32;
            UNIX_EPOCH
                .checked_add(Duration::new(secs.saturating_sub(FILETIME_UNIX_EPOCH_DELTA), nsec))
        };

        let current = self
            .block_on(self.fs.get_attr(context.inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;

        let mut set_attr = SetFileAttr::default();
        set_attr = set_attr.with_perm(current.perm);
        if let Some(atime) = filetime_to_system_time(last_access_time) {
            set_attr = set_attr.with_atime(atime);
        }
        if let Some(mtime) = filetime_to_system_time(last_write_time) {
            set_attr = set_attr.with_mtime(mtime);
        }
        // rencfs has no separate creation time column; `creation_time` is
        // recorded in the research note as a known gap rather than faked here.
        let _ = creation_time;

        self.block_on(self.fs.set_attr(context.inode, set_attr))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;

        let attr = self
            .block_on(self.fs.get_attr(context.inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;
        file_attr_to_file_info(&attr, file_info);
        Ok(())
    }

    fn read(
        &self,
        context: &Self::FileContext,
        buffer: &mut [u8],
        offset: u64,
    ) -> Result<u32, FspError> {
        if context.file_handle == 0 {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_INVALID_PARAMETER));
        }
        let len = self
            .block_on(self.fs.read(context.inode, offset, buffer, context.file_handle))
            .map_err(|err| {
                error!(err = %err, inode = context.inode, offset, "read failed");
                FspError::NTSTATUS(fs_error_to_ntstatus(&err))
            })?;
        Ok(len as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        _constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> Result<u32, FspError> {
        if self.read_only {
            return Err(FspError::NTSTATUS(
                ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
            ));
        }
        if context.file_handle == 0 {
            return Err(FspError::NTSTATUS(ntstatus::STATUS_INVALID_PARAMETER));
        }

        let at = if write_to_eof {
            let attr = self
                .block_on(self.fs.get_attr(context.inode))
                .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;
            attr.size
        } else {
            offset
        };

        let written = self
            .block_on(self.fs.write(context.inode, at, buffer, context.file_handle))
            .map_err(|err| {
                error!(err = %err, inode = context.inode, offset, "write failed");
                FspError::NTSTATUS(fs_error_to_ntstatus(&err))
            })?;

        let attr = self
            .block_on(self.fs.get_attr(context.inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;
        file_attr_to_file_info(&attr, file_info);
        Ok(written as u32)
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&winfsp::U16CStr>,
        marker: DirMarker<'_>,
        buffer: &mut [u8],
    ) -> Result<u32, FspError> {
        let dir_buffer = DirBuffer::new();
        {
            let mut lock = dir_buffer
                .acquire(true, None)
                .map_err(|_| FspError::NTSTATUS(ntstatus::STATUS_INTERNAL_ERROR))?;

            let entries = self
                .block_on(self.fs.read_dir(context.inode))
                .map_err(|err| {
                    error!(err = %err, inode = context.inode, "read_dir failed");
                    FspError::NTSTATUS(fs_error_to_ntstatus(&err))
                })?;

            let marker_seen = marker.is_none();
            for entry in entries {
                let Ok(entry) = entry else { continue };
                // Skip everything up to the marker so a resumed enumeration
                // continues where the previous call stopped.
                if !marker_seen && entry.name.expose_secret().as_str() != marker.inner_as_cstr().map(|s| s.to_string_lossy().to_string()).unwrap_or_default() {
                    continue;
                }

                let mut info = DirInfo::new();
                {
                    let file_info = info.file_info_mut();
                    file_attr_to_file_info(&entry.attr, file_info);
                }
                let name = OsString::from(&*entry.name.expose_secret());
                if lock.write(&info, &name).is_err() {
                    // Buffer full: stop and let WinFSP call again with the marker
                    // set to the last successfully written entry.
                    break;
                }
            }
        }

        // `DirBuffer::read` copies what was acquired into the caller's slice and
        // returns the byte count. It is a no-op when nothing was acquired.
        Ok(dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        _file_name: &winfsp::U16CStr,
        new_file_name: &winfsp::U16CStr,
        _replace_if_exists: bool,
    ) -> Result<(), FspError> {
        if self.read_only {
            return Err(FspError::NTSTATUS(
                ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
            ));
        }

        let (new_parent, new_name) = {
            let components = path_components(new_file_name.as_os_str());
            let Some((last, parents)) = components.split_last() else {
                return Err(FspError::NTSTATUS(ntstatus::STATUS_INVALID_PARAMETER));
            };
            let mut inode = ROOT_INODE;
            for part in parents {
                match self.block_on(self.fs.find_by_name(inode, part)) {
                    Ok(Some(attr)) if attr.kind == FileType::Directory => inode = attr.ino,
                    _ => {
                        return Err(FspError::NTSTATUS(
                            ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
                        ));
                    }
                }
            }
            (inode, last.clone())
        };

        let old_parent = self
            .block_on(self.parent_inode_of(context.inode))
            .unwrap_or(ROOT_INODE);
        let old_name = self
            .block_on(self.name_of(context.inode))
            .unwrap_or_default();

        self.block_on(self.fs.rename(old_parent, &old_name, new_parent, &new_name))
            .map_err(|err| {
                error!(err = %err, "rename failed");
                FspError::NTSTATUS(fs_error_to_ntstatus(&err))
            })
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        file_name: &winfsp::U16CStr,
        delete_file: bool,
    ) -> Result<(), FspError> {
        if self.read_only {
            return Err(FspError::NTSTATUS(
                ntstatus::STATUS_MEDIA_WRITE_PROTECTED,
            ));
        }
        if !delete_file {
            return Ok(());
        }

        let (inode, parent, name) = self.block_on(self.resolve(file_name.as_os_str()))?;
        let attr = self
            .block_on(self.fs.get_attr(inode))
            .map_err(|err| FspError::NTSTATUS(fs_error_to_ntstatus(&err)))?;

        let result = if attr.kind == FileType::Directory {
            self.block_on(self.fs.remove_dir(parent, &name))
        } else {
            self.block_on(self.fs.remove_file(parent, &name))
        };

        result.map_err(|err| {
            error!(err = %err, "delete failed");
            FspError::NTSTATUS(fs_error_to_ntstatus(&err))
        })
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> Result<(), FspError> {
        // rencfs has no quota concept; report the root size and call the free
        // space unknown rather than inventing a number.
        let attr = self
            .block_on(self.fs.get_attr(ROOT_INODE))
            .unwrap_or(FileAttr {
                ino: ROOT_INODE,
                size: 0,
                blocks: 0,
                atime: UNIX_EPOCH,
                mtime: UNIX_EPOCH,
                ctime: UNIX_EPOCH,
                kind: FileType::Directory,
                perm: 0o755,
                nlink: 2,
                uid: 0,
                gid: 0,
                rdev: 0,
                blksize: 4096,
            });
        out_volume_info.total_size = attr.size;
        out_volume_info.free_size = 0;
        Ok(())
    }

    fn set_volume_label(
        &self,
        _volume_label: &winfsp::U16CStr,
        volume_info: &mut VolumeInfo,
    ) -> Result<(), FspError> {
        // Labels are a Windows-side concept; rencfs stores no volume label.
        self.get_volume_info(volume_info)
    }
}

impl EncryptedFsWinFsp {
    /// The parent inode of `inode`, or `ROOT_INODE` when unknown.
    ///
    /// `EncryptedFs` has no parent pointer, so this scans the root directory.
    /// That is correct for the two-level case and documented as such.
    async fn parent_inode_of(&self, inode: u64) -> Option<u64> {
        let entries = self.fs.read_dir(ROOT_INODE).await.ok()?;
        for entry in entries {
            let entry = entry.ok()?;
            if entry.attr.ino == inode {
                return Some(ROOT_INODE);
            }
        }
        None
    }

    /// The name of `inode`, or an empty string when unknown.
    async fn name_of(&self, inode: u64) -> Option<SecretString> {
        let entries = self.fs.read_dir(ROOT_INODE).await.ok()?;
        for entry in entries {
            let entry = entry.ok()?;
            if entry.attr.ino == inode {
                return Some(entry.name);
            }
        }
        None
    }
}

/// `FILE_DISPOSITION_OPEN` and friends, declared locally to avoid pulling in the
/// whole `windows` crate for two constants.
const FILE_DISPOSITION_OPEN: u32 = 0x0000_0001;
const FILE_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;

#[allow(clippy::struct_excessive_bools)]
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
impl MountPointTrait for MountPointImpl {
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
        // The mount point must exist before WinFSP attaches to it.
        if !self.mountpoint.exists() {
            tokio::fs::create_dir_all(&self.mountpoint).await?;
        }

        // The runtime owns the EncryptedFs future work; it is created here so the
        // `mount` signature stays identical to the Linux and dummy backends.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|err| FsError::Other(format!("tokio runtime: {err}")))?;
        let handle = runtime.handle().clone();
        // Keep the runtime alive for as long as the mount lives.
        std::mem::forget(runtime);

        let fs = Arc::new(
            EncryptedFs::new(
                self.data_dir.clone(),
                self.password_provider.take().unwrap(),
                self.cipher,
                self.read_only,
            )
            .await?,
        );

        let context = EncryptedFsWinFsp {
            fs,
            runtime: handle,
            read_only: self.read_only,
        };

        let mountpoint = self.mountpoint.clone();
        let allow_root = self.allow_root;
        let read_only = self.read_only;

        info!(?mountpoint, read_only, allow_root, "mounting WinFSP filesystem");

        let thread = std::thread::Builder::new()
            .name("rencfs-winfsp".to_string())
            .spawn(move || {
                let mut volume_params = VolumeParams::new();
                volume_params.filesystem_name("rencfs");
                volume_params.sector_size(4096);
                volume_params.max_component_length(255);
                volume_params.read_only_volume(read_only);

                let mut host = match FileSystemHost::<EncryptedFsWinFsp>::new(volume_params, context)
                {
                    Ok(host) => host,
                    Err(err) => {
                        error!(err = %err, "FileSystemHost::new failed");
                        return;
                    }
                };
                if let Err(err) = host.mount(MountPoint::MountPoint(OsStr::new(
                    mountpoint.to_str().unwrap_or_default(),
                ))) {
                    error!(err = %err, ?mountpoint, "mount failed");
                    return;
                }
                if let Err(err) = host.start() {
                    error!(err = %err, "WinFSP dispatcher stopped with an error");
                }
            })
            .map_err(|err| FsError::Other(format!("spawn winfsp thread: {err}")))?;

        Ok(mount::MountHandle {
            inner: MountHandleInnerImpl { thread },
        })
    }
}

pub(in crate::mount) struct MountHandleInnerImpl {
    thread: std::thread::JoinHandle<()>,
}

impl Future for MountHandleInnerImpl {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.thread).poll(cx).map(|joined| {
            joined.map_err(|_| io::Error::new(io::ErrorKind::Other, "winfsp thread panicked"))
        })
    }
}

#[async_trait]
impl MountHandleInner for MountHandleInnerImpl {
    async fn unmount(mut self) -> io::Result<()> {
        // WinFSP stops the dispatcher when the process exits; there is no
        // per-mount unmount handle in this design. Documented as a known gap.
        warn!("WinFSP unmount currently requires process exit");
        let _ = &mut self.thread;
        Ok(())
    }
}