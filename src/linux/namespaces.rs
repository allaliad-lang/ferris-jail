//! Mount namespace construction for the namespace backend.
//!
//! The helper starts in the host mount namespace. We build a private tmpfs
//! root, bind-mount only the paths allowed by the policy, make it the new
//! root with `pivot_root`, and detach the old root. Processes can then only
//! reach what the policy mounted.
//!
//! References:
//! - [`mount(2)`](https://man7.org/linux/man-pages/man2/mount.2.html)
//! - [`mount_setattr(2)`](https://man7.org/linux/man-pages/man2/mount_setattr.2.html)
//! - [`pivot_root(2)`](https://man7.org/linux/man-pages/man2/pivot_root.2.html)
//! - [`umount2(2)`](https://man7.org/linux/man-pages/man2/umount2.2.html)
//! - [Shared subtrees](https://docs.kernel.org/filesystems/sharedsubtree.html)

use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs as unixfs;
use std::path::{Path, PathBuf};
use std::{mem, ptr};

use bitflags::bitflags;

use super::path_exceptions::PathExceptions;

/// Create the private root and populate it.
pub(crate) fn setup_mount_namespace(exceptions: PathExceptions) -> io::Result<()> {
    let root = make_root()?;
    let root_c = cstring(&root)?;

    mount_tmpfs(&root_c)?;

    // `/proc` is needed by most runtimes and by `ps`. This backend has no PID
    // namespace, so expose the host's procfs instead of mounting a fresh one:
    // a new procfs would belong to the initial user namespace and mounting it
    // from here is refused with `EPERM`. If the policy already bind-mounts
    // `/proc`, keep that mount (and its flags) instead of mounting over it.
    let proc_is_mounted_by_policy = exceptions.bind_mounts.contains_key(Path::new("/proc"));

    // Parents must be created before their children.
    let mut entries: Vec<(PathBuf, MountAttrFlags)> = exceptions.bind_mounts.into_iter().collect();
    entries.sort_by_key(|(path, _)| path.components().count());

    for (source, flags) in entries {
        let relative = source.strip_prefix("/").unwrap_or(&source);
        let destination = root.join(relative);

        prepare_destination(&source, &destination)?;
        bind_mount(&source, &destination)?;
        set_mount_flags(&destination, flags | MountAttrFlags::NOSUID)?;
    }

    for (link, target) in exceptions.symlinks {
        recreate_symlink(&root, &link, &target)?;
    }

    if !proc_is_mounted_by_policy {
        let proc_destination = root.join("proc");
        fs::create_dir_all(&proc_destination)?;
        bind_mount(Path::new("/proc"), &proc_destination)?;
    }

    swap_root(&root)?;

    Ok(())
}

/// Allocate an empty root directory with a name that cannot be predicted by
/// another user of the shared temporary directory.
fn make_root() -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let base = std::env::temp_dir();
    let pid = std::process::id();

    for attempt in 0..1024u32 {
        let candidate = base.join(format!(".ferris-jail-{pid}-{attempt}"));
        match fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate a private sandbox root",
    ))
}

/// Create the mount point for `source` inside `destination`.
///
/// A destination which already exists is left untouched: it was created by an
/// ancestor bind mount. Mounting a child of an already-mounted (and possibly
/// read-only) directory over its existing file or directory is fine, but
/// creating a *new* file there would fail with `EROFS`. This matters for
/// policies which allow both `/etc` and `/etc/ld.so.cache`, for example.
fn prepare_destination(source: &Path, destination: &Path) -> io::Result<()> {
    if destination.symlink_metadata().is_ok() {
        return Ok(());
    }

    let metadata = source.metadata()?;

    if metadata.is_dir() {
        fs::create_dir_all(destination)?;
    } else {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        File::create(destination)?;
    }

    Ok(())
}

/// Recreate a symlink which existed outside the bind-mounted set.
fn recreate_symlink(root: &Path, link: &Path, target: &Path) -> io::Result<()> {
    let relative = link.strip_prefix("/").unwrap_or(link);
    let destination = root.join(relative);

    // A parent directory was bind-mounted, so the link already exists.
    if destination.symlink_metadata().is_ok() {
        return Ok(());
    }

    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }

    unixfs::symlink(target, destination)
}

/// Give a bind mount the rights granted by the policy.
fn set_mount_flags(mount: &Path, flags: MountAttrFlags) -> io::Result<()> {
    #[repr(C)]
    #[derive(Default)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }

    let attrs = MountAttr {
        attr_set: flags.bits(),
        ..Default::default()
    };
    let path = cstring(mount)?;

    let result = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::AT_RECURSIVE,
            &attrs as *const MountAttr,
            mem::size_of::<MountAttr>(),
        )
    };

    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn mount_tmpfs(destination: &CStr) -> io::Result<()> {
    let fstype = c"tmpfs";
    let result = unsafe {
        libc::mount(
            ptr::null(),
            destination.as_ptr(),
            fstype.as_ptr(),
            0,
            ptr::null(),
        )
    };

    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn bind_mount(source: &Path, destination: &Path) -> io::Result<()> {
    let source = cstring(source)?;
    let destination = cstring(destination)?;
    let flags = libc::MS_BIND | libc::MS_REC;

    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            destination.as_ptr(),
            ptr::null(),
            flags,
            ptr::null(),
        )
    };

    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Replace the process root with `root` and detach the old one.
fn swap_root(root: &Path) -> io::Result<()> {
    let old_root = root.join(".old_root");
    fs::create_dir_all(&old_root)?;

    let root_c = cstring(root)?;
    let old_root_c = cstring(&old_root)?;

    let result =
        unsafe { libc::syscall(libc::SYS_pivot_root, root_c.as_ptr(), old_root_c.as_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }

    std::env::set_current_dir("/")?;

    let detached = c"/.old_root";
    unsafe {
        libc::umount2(detached.as_ptr(), libc::MNT_DETACH);
    }
    let _ = fs::remove_dir("/.old_root");

    let root = c"/";
    unsafe {
        libc::mount(
            ptr::null(),
            root.as_ptr(),
            ptr::null(),
            libc::MS_PRIVATE | libc::MS_REC,
            ptr::null(),
        );
    }

    Ok(())
}

/// Update the uid/gid maps after `unshare(CLONE_NEWUSER)`.
pub(crate) fn map_ids(
    parent_uid: u32,
    parent_gid: u32,
    child_uid: u32,
    child_gid: u32,
) -> io::Result<()> {
    fs::write("/proc/self/setgroups", b"deny")?;
    fs::write(
        "/proc/self/uid_map",
        format!("{child_uid} {parent_uid} 1\n"),
    )?;
    fs::write(
        "/proc/self/gid_map",
        format!("{child_gid} {parent_gid} 1\n"),
    )?;
    Ok(())
}

fn cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

bitflags! {
    /// Rights and attributes applied to a bind mount with `mount_setattr`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct MountAttrFlags: u64 {
        const RDONLY      = 0x00000001;
        const NOSUID      = 0x00000002;
        const NODEV       = 0x00000004;
        const NOEXEC      = 0x00000008;
    }
}
