//! Linux backend: Landlock and/or mount namespaces, followed by seccomp.

use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::{Backend, JailError, JailResult, Policy};

use capabilities::Capabilities;

mod capabilities;
mod landlock;
mod namespace;
mod namespaces;
mod path_exceptions;
mod restrictions;
mod seccomp;

pub(crate) fn apply_and_exec(policy: &Policy) -> JailResult<()> {
    crate::limits::apply(&policy.limits)?;
    harden_process()?;

    match policy.backend {
        Backend::Trusted => {}

        Backend::Landlock => {
            Capabilities::LANDLOCK_FALLBACK.ensure_covers(policy, "the Landlock backend")?;
            landlock::apply(policy)?;
        }

        Backend::Namespace => {
            Capabilities::NAMESPACE.ensure_covers(policy, "the namespace backend")?;
            if !namespace::apply(policy)
                .map_err(|error| JailError::Setup(format!("namespace backend failed: {error}")))?
            {
                return Err(JailError::Unsupported(
                    "the namespace backend is unavailable: unprivileged user namespaces are \
                     disabled or their uid/gid maps cannot be written"
                        .into(),
                ));
            }
        }

        Backend::Auto => {
            // A user namespace may be unavailable (Ubuntu 24.04 AppArmor
            // restriction, older kernels). `namespace::apply` reports
            // "unavailable" before doing irreversible work, so we can then fall
            // back to Landlock. Any failure *after* mounts have started is
            // fatal and is propagated.
            if !namespace::apply(policy)? {
                // Only fall back when Landlock + seccomp can still enforce
                // everything the caller asked for. Never downgrade silently.
                Capabilities::LANDLOCK_FALLBACK.ensure_covers(policy, "the Landlock fallback")?;
                landlock::apply(policy)?;
            }
        }
        Backend::Seatbelt => {
            return Err(JailError::Unsupported(
                "Seatbelt is only available on macOS".into(),
            ));
        }
    }

    // `chdir` happens after the filesystem backend so that the path is resolved
    // inside a mount namespace if one was created.
    if let Some(cwd) = &policy.cwd {
        std::env::set_current_dir(cwd).map_err(|error| {
            JailError::Setup(format!("cannot enter cwd `{}`: {error}", cwd.display()))
        })?;
    }

    // Seccomp is always last: everything the helper needed (unshare, mount,
    // Landlock) must already be done.
    seccomp::apply(policy)?;

    exec(policy)
}

fn exec(policy: &Policy) -> JailResult<()> {
    let mut command = Command::new(&policy.program);
    command.args(&policy.args);
    if policy.clear_env {
        command.env_clear();
    }
    command.envs(&policy.env);

    // Never let the target inherit descriptors opened by the host: Landlock
    // does not revoke access through already-open files or sockets.
    crate::fds::close_inherited()?;

    let error = command.exec();
    Err(JailError::Setup(format!(
        "cannot execute `{}`: {error}",
        policy.program.display()
    )))
}

/// Isolation flags which apply to every backend.
fn harden_process() -> JailResult<()> {
    // Kill the helper (and therefore the command) if the host dies.
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(JailError::Setup(format!(
            "PR_SET_PDEATHSIG failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // If the parent already died between fork and prctl, do not continue.
    if unsafe { libc::getppid() } == 1 {
        return Err(JailError::Setup(
            "parent process disappeared before sandbox setup".into(),
        ));
    }

    // Required by both Landlock and seccomp.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(JailError::Setup(format!(
            "PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // Put the command in its own session so the host can kill the whole tree
    // with `kill(-pid, ...)`.
    if unsafe { libc::setsid() } == -1 {
        let error = std::io::Error::last_os_error();
        // EPERM means we are already a process-group leader, which is fine.
        if error.raw_os_error() != Some(libc::EPERM) {
            return Err(JailError::Setup(format!("setsid failed: {error}")));
        }
    }

    Ok(())
}
