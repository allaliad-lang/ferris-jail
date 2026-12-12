//! Mount/user namespace backend.
//!
//! This backend gives stronger isolation than Landlock (it also hides
//! processes' filesystem layout and can create a private network namespace)
//! but requires unprivileged user namespaces, which some distributions disable
//! for unprivileged processes.
//!
//! `apply` returns `Ok(false)` when a user namespace cannot be created. At
//! that point no irreversible change has happened, so the caller may fall back
//! to Landlock. Once mount setup starts, every failure is fatal.
//!
//! References:
//! - [`user_namespaces(7)`](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
//! - [`mount_namespaces(7)`](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html)
//! - [`network_namespaces(7)`](https://man7.org/linux/man-pages/man7/network_namespaces.7.html)
//! - [`unshare(2)`](https://man7.org/linux/man-pages/man2/unshare.2.html)

use crate::{JailError, JailResult, Network, Policy};

use super::namespaces;
use super::path_exceptions::PathExceptions;

pub(crate) fn apply(policy: &Policy) -> JailResult<bool> {
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };

    // Step 1: user namespace. If this fails, the system does not allow it and
    // the caller should use Landlock instead.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::ENOSYS) | Some(libc::EINVAL) => {
                Ok(false)
            }
            _ => Err(JailError::Setup(format!(
                "cannot create user namespace: {error}"
            ))),
        };
    }

    // Writing the uid/gid maps is the operation most often blocked by
    // distribution policy. Falling back to Landlock is still safe here.
    if namespaces::map_ids(euid, egid, 0, 0).is_err() {
        return Ok(false);
    }

    // Step 2: irreversible isolation from the host namespace.
    let mut flags = libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
    if policy.network == Network::Deny {
        flags |= libc::CLONE_NEWNET;
    }
    if unsafe { libc::unshare(flags) } != 0 {
        return Err(JailError::Setup(format!(
            "cannot create mount namespace: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut paths = PathExceptions::default();
    for rule in &policy.rules {
        paths.update(rule.path.clone(), rule.access.write, rule.access.execute)?;
    }

    // `setup_mount_namespace` bind-mounts the host `/proc` into the private
    // root. A *fresh* procfs cannot be mounted here: this backend does not
    // create a PID namespace, so `/proc` belongs to the initial user
    // namespace and mounting over it requires capabilities we do not have in
    // this user namespace (it fails with `EPERM` on enforcing kernels).
    namespaces::setup_mount_namespace(paths)
        .map_err(|error| JailError::Setup(format!("mount namespace setup: {error}")))?;

    Ok(true)
}
