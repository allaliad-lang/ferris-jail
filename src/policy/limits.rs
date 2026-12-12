// `RLIMIT_*` constants are `u32` on glibc and `i32` on macOS. The `as i32`
// casts below are required on Linux and redundant on macOS, where the lint
// fires.
#![allow(clippy::unnecessary_cast)]

use crate::{JailError, JailResult};
use serde::{Deserialize, Serialize};

/// Resource limits applied with `setrlimit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// `RLIMIT_CORE`. Defaults to 0 to avoid dumping secrets to disk.
    pub core_size: Option<u64>,

    /// `RLIMIT_NOFILE`.
    pub nofile: Option<u64>,

    /// `RLIMIT_FSIZE`, in bytes.
    pub fsize: Option<u64>,

    /// `RLIMIT_CPU`, in seconds.
    pub cpu_seconds: Option<u64>,

    /// `RLIMIT_AS`, in bytes. Disabled by default: some toolchains reserve a
    /// large address space.
    pub address_space: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            core_size: Some(0),
            nofile: Some(4096),
            fsize: Some(1024 * 1024 * 1024),
            cpu_seconds: None,
            address_space: None,
        }
    }
}

/// Apply `setrlimit` limits to the current (helper) process.
///
/// Failures are fatal: a limit which was requested by the policy must be in
/// force before the target command runs.
pub(crate) fn apply(limits: &Limits) -> JailResult<()> {
    if let Some(value) = limits.core_size {
        set(libc::RLIMIT_CORE as i32, value, "RLIMIT_CORE")?;
    }
    if let Some(value) = limits.nofile {
        set(libc::RLIMIT_NOFILE as i32, value, "RLIMIT_NOFILE")?;
    }
    if let Some(value) = limits.fsize {
        set(libc::RLIMIT_FSIZE as i32, value, "RLIMIT_FSIZE")?;
    }
    if let Some(value) = limits.cpu_seconds {
        set(libc::RLIMIT_CPU as i32, value, "RLIMIT_CPU")?;
    }
    if let Some(value) = limits.address_space {
        set(libc::RLIMIT_AS as i32, value, "RLIMIT_AS")?;
    }
    Ok(())
}

/// Sets an `RLIMIT`.
///
/// ### Arguments
///
/// #### `resource`
///
/// The targeted resource you want to set.
///
/// See [`getrlimit(2)`](https://man7.org/linux/man-pages/man2/getrlimit.2.html)
/// and [`setrlimit(2)`](https://man7.org/linux/man-pages/man2/setrlimit.2.html).
///
/// #### `value`
///
/// The exact value you want to set, for `rlim_cur` and `rlim_max`
///
/// #### `name`
///
/// The name of the limit you're trying to set (used when returning an error, if needed).
fn set(resource: libc::c_int, value: u64, name: &str) -> JailResult<()> {
    let limit = libc::rlimit {
        rlim_cur: value as libc::rlim_t,
        rlim_max: value as libc::rlim_t,
    };

    // glibc declares `setrlimit` with a `u32` resource type while macOS (and
    // musl) use `c_int`.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let result = unsafe { libc::setrlimit(resource as libc::__rlimit_resource_t, &limit) };
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let result = unsafe { libc::setrlimit(resource, &limit) };

    if result != 0 {
        return Err(JailError::Setup(format!(
            "cannot set {name} to {value}: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(())
}
