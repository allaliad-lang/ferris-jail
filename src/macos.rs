//! macOS Seatbelt backend.
//!
//! `sandbox_init` is deprecated but remains the only stable way to install a
//! Sandbox profile from a third-party process. It is called from the
//! single-threaded helper, never from a GCode/Tokio process.
//!
//! References:
//! - [`sandbox_init(3)`](https://www.unix.com/man-page/osx/3/sandbox_init/)
//! - [`sandbox-exec(1)`](https://www.unix.com/man-page/osx/1/sandbox-exec/)
//! - [Seatbelt profile language](https://reverse.put.as/wp-content/uploads/2011/09/Apple-Sandbox-Guide-v1.0.pdf)

use std::ffi::{CStr, CString};
use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::{JailError, JailResult, Network, Policy};

pub(crate) fn apply_and_exec(policy: &Policy) -> JailResult<()> {
    crate::limits::apply(&policy.limits)?;

    if unsafe { libc::setsid() } == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EPERM) {
            return Err(JailError::Setup(format!("setsid failed: {error}")));
        }
    }

    let profile = build_profile(policy)?;

    apply_profile(&profile)?;

    if let Some(cwd) = &policy.cwd {
        std::env::set_current_dir(cwd).map_err(|error| {
            JailError::Setup(format!("cannot enter cwd `{}`: {error}", cwd.display()))
        })?;
    }

    let mut command = Command::new(&policy.program);
    command.args(&policy.args);
    if policy.clear_env {
        command.env_clear();
    }
    command.envs(&policy.env);

    // Seatbelt does not revoke access through already-open descriptors.
    crate::fds::close_inherited()?;

    let error = command.exec();
    Err(JailError::Setup(format!(
        "cannot execute `{}`: {error}",
        policy.program.display()
    )))
}

fn build_profile(policy: &Policy) -> JailResult<CString> {
    let mut profile = String::new();
    profile.push_str("(version 1)\n");
    profile.push_str("(deny default)\n");
    profile.push_str("(allow process-fork)\n");
    profile.push_str("(allow signal (target self))\n");
    profile.push_str("(allow sysctl-read)\n");
    profile.push_str("(allow mach-lookup)\n");
    profile.push_str("(allow file-read-metadata)\n");
    // A sandboxed process on macOS needs to read the root directory itself at
    // startup; allowing only subtrees of "/" makes it abort (SIGABRT) in dyld.
    profile.push_str("(allow file-read-data (literal \"/\"))\n");
    profile.push_str("(allow file-read* file-write* (subpath \"/dev\"))\n");

    // Sort by component count so parents are emitted before children.
    let mut rules: Vec<_> = policy.rules.iter().collect();
    rules.sort_by_key(|rule| rule.path.components().count());

    for rule in rules {
        let path = escape_path(&rule.path)?;
        if rule.access.read {
            profile.push_str(&format!("(allow file-read* (subpath {path}))\n"));
        }
        if rule.access.write {
            profile.push_str(&format!("(allow file-write* (subpath {path}))\n"));
        }
        if rule.access.execute {
            profile.push_str(&format!("(allow process-exec (subpath {path}))\n"));
        }
    }

    match policy.network {
        Network::Allow => profile.push_str("(allow network*)\n"),
        Network::Deny => profile.push_str("(deny network*)\n"),
    }

    CString::new(profile)
        .map_err(|_| JailError::Policy("sandbox profile contains a NUL byte".into()))
}

fn escape_path(path: &std::path::Path) -> JailResult<String> {
    let canonical =
        std::fs::canonicalize(path).map_err(|_| JailError::InvalidPath(path.to_path_buf()))?;

    let mut text = canonical
        .into_os_string()
        .into_string()
        .map_err(|_| JailError::InvalidPath(path.to_path_buf()))?;

    while text.ends_with('/') && text != "/" {
        text.pop();
    }

    text = text.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{text}\""))
}

fn apply_profile(profile: &CStr) -> JailResult<()> {
    let mut error = std::ptr::null_mut();

    let result = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };

    if result == 0 {
        return Ok(());
    }

    let message = if error.is_null() {
        "sandbox_init failed".to_string()
    } else {
        unsafe {
            let text = CStr::from_ptr(error).to_string_lossy().into_owned();
            sandbox_free_error(error);
            text
        }
    };

    Err(JailError::Setup(message))
}

unsafe extern "C" {
    fn sandbox_init(
        profile: *const libc::c_char,
        flags: u64,
        errorbuf: *mut *mut libc::c_char,
    ) -> libc::c_int;

    fn sandbox_free_error(errorbuf: *mut libc::c_char);
}
