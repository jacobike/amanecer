// SPDX-License-Identifier: GPL-3.0-or-later
use crate::case::nonce;
use serde::Serialize;
use std::{
    fs,
    fs::File,
    io,
    io::Read,
    io::Write,
    path::{Component, Path},
};

const MAX_BYTES: u64 = 4 << 20;

impl Directory {
    pub(crate) fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open_record(name)?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "case record exceeds its read budget",
            ));
        }
        Ok(bytes)
    }

    pub(crate) fn replace(&self, name: &str, value: &impl Serialize) -> io::Result<()> {
        match self.open_record(name) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let value = serde_json::to_value(value).map_err(io::Error::other)?;
        let bytes = serde_json::to_vec_pretty(&value).map_err(io::Error::other)?;
        if bytes.len() as u64 >= MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "case record exceeds its write budget",
            ));
        }
        let temporary = format!(".case-{}.tmp", nonce::<16>()?);
        let mut file = self.create_record(&temporary)?;
        let result = (|| {
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            self.rename_record(&temporary, name)
        })();
        if result.is_err() {
            self.remove_record(&temporary);
        }
        result
    }
}

fn check_name(name: &str) -> io::Result<&str> {
    let mut parts = Path::new(name).components();
    if !matches!(parts.next(), Some(Component::Normal(part)) if part == name)
        || parts.next().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "case record path must be a single relative component",
        ));
    }
    Ok(name)
}

fn invalid_record() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "case record must be a regular file inside the case",
    )
}

#[cfg(unix)]
pub(crate) use unix::Directory;

#[cfg(unix)]
mod unix {
    use super::*;
    use rustix::{
        fs::{self as rx, AtFlags, Mode, OFlags},
        io::Errno,
    };
    use std::os::unix::fs::MetadataExt;

    pub(crate) struct Directory(File);

    impl Directory {
        pub(crate) fn open(case: &Path, directory: &str, create: bool) -> io::Result<Self> {
            let directory = check_name(directory)?;
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let case = rx::open(fs::canonicalize(case)?, flags, Mode::empty())?;
            if create {
                match rx::mkdirat(&case, directory, Mode::from_bits_truncate(0o700)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(Self(File::from(rx::openat(
                &case,
                directory,
                flags,
                Mode::empty(),
            )?)))
        }

        pub(crate) fn open_record(&self, name: &str) -> io::Result<File> {
            self.open_record_with(name, OFlags::RDONLY)
        }

        pub(crate) fn open_record_writable(&self, name: &str) -> io::Result<File> {
            self.open_record_with(name, OFlags::RDWR)
        }

        fn open_record_with(&self, name: &str, access: OFlags) -> io::Result<File> {
            let flags = access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let name = check_name(name)?;
            // A writer replaces a record by renaming a new file over it. A file opened just
            // before the rename has no link left: open the name again to get the new record.
            for _ in 0..8 {
                let file = File::from(rx::openat(&self.0, name, flags, Mode::empty())?);
                let meta = file.metadata()?;
                if meta.is_file() && meta.nlink() == 0 {
                    continue;
                }
                if !meta.is_file() || meta.nlink() != 1 {
                    return Err(invalid_record());
                }
                return Ok(file);
            }
            Err(invalid_record())
        }

        pub(crate) fn create_record(&self, name: &str) -> io::Result<File> {
            let flags =
                OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
            Ok(File::from(rx::openat(
                &self.0,
                check_name(name)?,
                flags,
                Mode::from_bits_truncate(0o600),
            )?))
        }

        pub(crate) fn rename_record(&self, old: &str, new: &str) -> io::Result<()> {
            rx::renameat(&self.0, check_name(old)?, &self.0, check_name(new)?)?;
            self.0.sync_all()
        }

        pub(crate) fn remove_record(&self, name: &str) {
            if let Ok(name) = check_name(name) {
                let _ = rx::unlinkat(&self.0, name, AtFlags::empty());
            }
        }
    }
}

#[cfg(not(unix))]
pub(crate) use portable::Directory;

#[cfg(not(unix))]
mod portable {
    use super::*;
    use std::{fs::OpenOptions, path::PathBuf};

    pub(crate) struct Directory {
        path: PathBuf,
        #[cfg(windows)]
        _parent: File,
        #[cfg(windows)]
        _directory: File,
    }

    impl Directory {
        pub(crate) fn open(case: &Path, directory: &str, create: bool) -> io::Result<Self> {
            let case = fs::canonicalize(case)?;
            #[cfg(windows)]
            let parent = hold_directory(&case)?;
            let path = case.join(check_name(directory)?);
            if create {
                match fs::create_dir(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
            }
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_dir() || is_reparse(&meta) || fs::canonicalize(&path)? != path {
                return Err(invalid_record());
            }
            Ok(Self {
                #[cfg(windows)]
                _directory: hold_directory(&path)?,
                #[cfg(windows)]
                _parent: parent,
                path,
            })
        }

        fn path(&self, name: &str) -> io::Result<PathBuf> {
            if fs::canonicalize(&self.path)? != self.path {
                return Err(invalid_record());
            }
            Ok(self.path.join(check_name(name)?))
        }

        pub(crate) fn open_record(&self, name: &str) -> io::Result<File> {
            self.open_record_with(name, false)
        }

        pub(crate) fn open_record_writable(&self, name: &str) -> io::Result<File> {
            self.open_record_with(name, true)
        }

        fn open_record_with(&self, name: &str, writable: bool) -> io::Result<File> {
            let path = self.path(name)?;
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file() || is_reparse(&meta) {
                return Err(invalid_record());
            }
            let mut options = OpenOptions::new();
            options.read(true).write(writable);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
            }
            let file = options.open(path)?;
            let meta = file.metadata()?;
            if !meta.is_file() || is_reparse(&meta) {
                return Err(invalid_record());
            }
            Ok(file)
        }

        pub(crate) fn create_record(&self, name: &str) -> io::Result<File> {
            File::create_new(self.path(name)?)
        }

        pub(crate) fn rename_record(&self, old: &str, new: &str) -> io::Result<()> {
            fs::rename(self.path(old)?, self.path(new)?)
        }

        pub(crate) fn remove_record(&self, name: &str) {
            if let Ok(path) = self.path(name) {
                let _ = fs::remove_file(path);
            }
        }
    }

    #[cfg(windows)]
    fn hold_directory(path: &Path) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 0x00000001;
        const FILE_SHARE_WRITE: u32 = 0x00000002;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x02000000;
        let file = OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_dir() || is_reparse(&meta) {
            return Err(invalid_record());
        }
        Ok(file)
    }

    fn is_reparse(metadata: &fs::Metadata) -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            metadata.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
        }
        #[cfg(not(windows))]
        metadata.file_type().is_symlink()
    }
}
