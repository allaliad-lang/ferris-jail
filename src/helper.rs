use std::ffi::OsStr;
use std::os::fd::RawFd;
use std::process::ExitCode;

/// Hidden argument which switches the current binary into helper mode.
pub const HELPER_ARG: &str = "--ferris-jail-helper";

/// For production, use [`init`](`crate::init`) or `macro` feature.
///
/// Else, this function must be called as the first statement of `main`.
///
/// Returns [`None`] in normal mode. In helper mode it applies the sandbox and
/// never returns (it `exec`s the target). If setup fails it returns a failure
/// exit code; the parent then observes a non-zero exit instead of a command
/// running without confinement.
///
/// The policy is read from the anonymous file descriptor passed on the command
/// line, so the helper never touches the filesystem before applying the
/// sandbox.
pub fn run_helper_if_requested() -> Option<ExitCode> {
    let mut args = std::env::args_os();
    let _ = args.next();

    if args.next().as_deref() != Some(OsStr::new(HELPER_ARG)) {
        return None;
    }

    let Some(value) = args.next() else {
        eprintln!("ferris-jail: helper mode requires a policy file descriptor");
        return Some(ExitCode::FAILURE);
    };

    let Some(fd) = value.to_str().and_then(|text| text.parse::<RawFd>().ok()) else {
        eprintln!("ferris-jail: invalid policy file descriptor: {value:?}");
        return Some(ExitCode::FAILURE);
    };

    Some(run_helper(fd))
}

fn run_helper(fd: RawFd) -> ExitCode {
    let policy = match crate::transport::unseal(fd) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("ferris-jail: cannot read policy: {error}");
            return ExitCode::FAILURE;
        }
    };

    match apply_and_exec(&policy) {
        Ok(()) => unreachable!("apply_and_exec only returns on failure"),
        Err(error) => {
            eprintln!("ferris-jail: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_and_exec(policy: &crate::Policy) -> crate::JailResult<()> {
    crate::linux::apply_and_exec(policy)
}

#[cfg(target_os = "macos")]
fn apply_and_exec(policy: &crate::Policy) -> crate::JailResult<()> {
    crate::macos::apply_and_exec(policy)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn apply_and_exec(_policy: &crate::Policy) -> crate::JailResult<()> {
    Err(JailError::Unsupported(
        "ferris-jail only supports Linux and macOS".into(),
    ))
}
