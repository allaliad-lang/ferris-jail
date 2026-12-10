use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use crate::JailResult;

use super::namespaces::MountAttrFlags;

/// Filesystem entries which must be visible inside the mount namespace.
#[derive(Default)]
pub(crate) struct PathExceptions {
    /// Canonical path -> mount flags.
    pub(crate) bind_mounts: HashMap<PathBuf, MountAttrFlags>,
    /// Original symlink path -> canonical target, for paths like `/bin`.
    pub(crate) symlinks: Vec<(PathBuf, PathBuf)>,
}

impl PathExceptions {
    /// Add a path, merging its rights with an existing entry.
    pub(crate) fn update(
        &mut self,
        path: PathBuf,
        writable: bool,
        executable: bool,
    ) -> JailResult<()> {
        let absolute = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()?.join(&path)
        };
        let absolute = normalize(&absolute);

        let canonical = std::fs::canonicalize(&absolute)
            .map_err(|_| crate::JailError::InvalidPath(path.clone()))?;

        if absolute != canonical {
            self.symlinks.push((absolute, canonical.clone()));
        }

        let flags = self
            .bind_mounts
            .entry(canonical)
            .or_insert(MountAttrFlags::RDONLY | MountAttrFlags::NOEXEC);

        if writable {
            *flags = flags.difference(MountAttrFlags::RDONLY);
        }
        if executable {
            *flags = flags.difference(MountAttrFlags::NOEXEC);
        }

        Ok(())
    }
}

/// Resolve `.` and `..` without touching the filesystem.
pub(crate) fn normalize(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();

    for component in path.components() {
        match component {
            Component::Prefix(_) => {}
            Component::RootDir => result.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            Component::Normal(segment) => result.push(segment),
        }
    }

    result
}
