use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitCode;

use crate::read_helper_policy;

/// Hidden argument which switches the current binary into helper mode.
pub const HELPER_ARG: &str = "--ferris-jail-helper";

/// Must be called as the first statement of `main`.
///
/// Returns [`None`] in normal mode. In helper mode it applies the sandbox and
/// never returns (it `exec`s the target). If setup fails it returns a failure
/// exit code; the parent then observes a non-zero exit instead of a command
/// running without confinement.
pub fn run_helper_if_requested() -> Option<ExitCode> {
    let mut args = std::env::args_os();
    let _ = args.next();

    if args.next().as_deref() != Some(OsStr::new(HELPER_ARG)) {
        return None;
    }

    let Some(path) = args.next() else {
        eprintln!("ferris-jail: helper mode requires a policy file");
        return Some(ExitCode::FAILURE);
    };

    Some(run_helper(Path::new(&path)))
}

fn run_helper(path: &Path) -> ExitCode {
    let policy = match read_helper_policy(path) {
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
