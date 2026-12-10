use crate::{JailError, JailResult, Limits};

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

fn set(resource: libc::c_int, value: u64, name: &str) -> JailResult<()> {
    let limit = libc::rlimit {
        rlim_cur: value as libc::rlim_t,
        rlim_max: value as libc::rlim_t,
    };
    if unsafe { libc::setrlimit(resource as u32, &limit) } != 0 {
        return Err(JailError::Setup(format!(
            "cannot set {name} to {value}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
