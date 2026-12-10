//! `ferris-jail` confines a child process with OS mechanisms.
//!
//! The API is deliberately small:
//!
//! 1. Build a [`Policy`] describing the command and what it may access.
//!
//! 2. Call [`Jail::command`] (or [`Jail::spawn`]) from the host process. This
//!    re-executes the current binary in helper mode.
//! 3. Call [`run_helper_if_requested`] at the very start of `main`, before any
//!    threads are spawned. In helper mode it never returns: it applies the
//!    policy and `exec`s the target command.
//!
//! Running the policy in a fresh single-threaded helper is what makes the
//! sandbox reliable: it works with Tokio, it lets macOS call `sandbox_init`
//! safely, and any setup failure exits non-zero instead of running the command
//! unconfined.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

mod errors;
mod helper;
mod policy;

#[cfg(feature = "macro")]
pub use ferris_jail_macros::main;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
mod macos;

pub use policy::limits;
pub use errors::{JailError, JailResult};
pub use helper::{HELPER_ARG, run_helper_if_requested};
pub use policy::{Access, Backend, Limits, Network, Policy, Rule, is_within};

static POLICY_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn init() {
    if let Some(code) = run_helper_if_requested() {
        std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
    }
}

/// A configured sandbox, ready to launch.
#[derive(Debug, Clone)]
pub struct Jail {
    policy: Policy,
}

impl Jail {
    pub fn new(policy: Policy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Build the [`std::process::Command`] which runs the helper.
    ///
    /// The returned command inherits stdio by default. Callers may change
    /// stdio, then spawn it directly or convert it to [`tokio::process::Command`].
    /// The helper re-`exec`s `policy.program`, so the returned child *is* the
    /// sandboxed command after startup.
    pub fn command(&self) -> JailResult<std::process::Command> {
        self.policy.validate()?;

        let current_exe = std::env::current_exe().map_err(|error| {
            JailError::Setup(format!("cannot locate current executable: {error}"))
        })?;

        let policy_path = write_policy(&self.policy)?;

        let mut command = std::process::Command::new(current_exe);
        command.arg(HELPER_ARG).arg(policy_path);
        Ok(command)
    }

    /// Spawn the sandboxed command and return the child handle.
    pub fn spawn(&self) -> JailResult<std::process::Child> {
        let mut command = self.command()?;
        command.spawn().map_err(JailError::from)
    }
}

/// Serialize the policy into a private file readable only by the current user.
fn write_policy(policy: &Policy) -> JailResult<PathBuf> {
    let counter = POLICY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let name = format!("ferris-jail-{}-{counter}-{nanos}.json", std::process::id());
    let path = std::env::temp_dir().join(name);

    let encoded = serde_json::to_vec(policy)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(&encoded)?;
    file.flush()?;

    Ok(path)
}

/// Read and delete the policy file passed to the helper.
pub(crate) fn read_helper_policy(path: &std::path::Path) -> JailResult<Policy> {
    let bytes = std::fs::read(path)?;
    // Remove the file even if parsing fails: it may contain paths but no
    // secrets, and leaving it behind would litter `/tmp`.
    let _ = std::fs::remove_file(path);
    let policy: Policy = serde_json::from_slice(&bytes)?;
    policy.validate()?;
    Ok(policy)
}
