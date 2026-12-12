//! `ferris-jail` confines a child process with OS mechanisms.
//!
#![doc = include_str!(concat!(env!("OUT_DIR"), "/logo.html"))]
//!
//! ## Quickstart
//!
//! With the optional `macro` feature:
//!
//! ```toml
//! ferris-jail = { version = "0.1", features = ["macro"] }
//! ```
//!
//! ```ignore
//! use ferris_jail::{Jail, Policy};
//!
//! #[ferris_jail::main]
//! fn main() {
//!     let status = Jail::new(
//!
//!     Policy::new("/bin/bash")
//!         .args(["-c", "cargo test"])
//!         .cwd("/path/to/project")
//!         .read_write("/path/to/project")
//!         .read_execute("/usr"),
//!     )
//!     .run()
//!     .expect("sandbox setup failed");
//!
//!     assert!(status.success());
//! }
//! ```
//!
//! For more usage information, refer to the [`README`](https://github.com/allaliad-lang/ferris-jail) of the repository.
//!
//! ## Platform mechanisms
//!
//! | Platform | Filesystem | Network | Syscalls |
//! | --- | --- | --- | --- |
//! | Linux, `Backend::Namespace` | user + mount namespaces (`pivot_root`) | network namespace (`CLONE_NEWNET`) | seccomp |
//! | Linux, `Backend::Landlock` | Landlock | seccomp (`socket` family allow-list) | seccomp |
//! | Linux, `Backend::Auto` | namespaces, then Landlock | namespaces, then seccomp | seccomp |
//! | macOS | Seatbelt (`sandbox_init`) | Seatbelt | Seatbelt |
//!
//! References:
//! - [Landlock userspace API](https://docs.kernel.org/userspace-api/landlock.html)
//! - [`seccomp(2)`](https://man7.org/linux/man-pages/man2/seccomp.2.html)
//! - [`namespaces(7)`](https://man7.org/linux/man-pages/man7/namespaces.7.html)
//! - [`sandbox_init(3)`](https://www.unix.com/man-page/osx/3/sandbox_init/)

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{ExitCode, Output, Stdio};

mod errors;
mod fds;
mod helper;
mod policy;
mod transport;

#[cfg(feature = "macro")]
pub use ferris_jail_macros::main;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
mod macos;

pub use errors::{JailError, JailResult};
pub use helper::{HELPER_ARG, run_helper_if_requested};
pub use policy::limits;
pub use policy::{Access, Backend, Limits, Network, Policy, Rule, is_within};

/// Must be called first thing in `main`, before any thread is spawned.
///
/// In helper mode this applies the sandbox and `exec`s the target, so it never
/// returns. In normal mode it returns immediately.
///
/// The `macro` feature's `#[ferris_jail::main]` attribute inserts this call for you, including for `async fn main`.
///
/// ### Example
///
/// ```no_run
/// use ferris_jail::{init, Jail};
///
/// fn main() {
///     init();
///
///     let _ = Jail::shell("echo hello")
///         .execute(".")
///         .run();
/// }
/// ```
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

    /// Convenience constructor for `bash -c <command>`.
    ///
    ///
    /// ### Example
    ///
    /// ```no_run
    /// use ferris_jail::Jail;
    ///
    /// fn main() {
    ///     ferris_jail::init();
    ///
    ///     let _ = Jail::shell("cargo test")
    ///         .read_write(".")
    ///         .read_execute("/usr")
    ///         .run();
    /// }
    /// ```
    ///
    pub fn shell(command: impl Into<String>) -> Self {
        Self::new(Policy::new("/bin/bash").arg("-c").arg(command))
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Append a single argument to the command.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.policy = self.policy.arg(arg);
        self
    }

    /// Append many arguments to the command.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.policy = self.policy.args(args);
        self
    }

    /// Set the working directory of the sandboxed command.
    pub fn cwd(mut self, cwd: impl Into<std::path::PathBuf>) -> Self {
        self.policy = self.policy.cwd(cwd);
        self
    }

    /// Add an environment variable for the sandboxed command.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.policy = self.policy.env(key, value);
        self
    }

    /// Add many environment variables for the sandboxed command.
    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.policy = self.policy.envs(vars);
        self
    }

    /// Start from an empty environment instead of inheriting the parent's.
    pub fn clear_env(mut self, clear: bool) -> Self {
        self.policy = self.policy.clear_env(clear);
        self
    }

    /// Select the backend.
    pub fn backend(mut self, backend: Backend) -> Self {
        self.policy = self.policy.backend(backend);
        self
    }

    /// Set the network policy.
    pub fn network(mut self, network: Network) -> Self {
        self.policy = self.policy.network(network);
        self
    }

    /// Set the resource limits.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.policy = self.policy.limits(limits);
        self
    }

    /// Add a rule with explicit access flags.
    pub fn rule(mut self, path: impl Into<std::path::PathBuf>, access: Access) -> Self {
        self.policy = self.policy.rule(path, access);
        self
    }

    /// Allow reading `path`.
    pub fn read(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.policy = self.policy.read(path);
        self
    }

    /// Allow writing `path`.
    pub fn write(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.policy = self.policy.write(path);
        self
    }

    /// Allow executing `path`.
    pub fn execute(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.policy = self.policy.execute(path);
        self
    }

    /// Allow reading and writing `path`.
    pub fn read_write(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.policy = self.policy.read_write(path);
        self
    }

    /// Allow reading and executing `path`.
    pub fn read_execute(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.policy = self.policy.read_execute(path);
        self
    }

    /// Build the [`std::process::Command`] which runs the helper.
    ///
    /// The returned command inherits stdio by default. Callers may change
    /// stdio, then spawn it directly or convert it to `tokio::process::Command`. The helper re-`exec`s `policy.program`, so
    /// the returned child *is* the sandboxed command after startup.
    ///
    /// The policy is handed to the helper through an anonymous, inherited file
    /// descriptor, so nothing is ever written to disk.
    pub fn command(&self) -> JailResult<std::process::Command> {
        self.policy.validate()?;

        let current_exe = std::env::current_exe().map_err(|error| {
            JailError::Setup(format!("cannot locate current executable: {error}"))
        })?;

        let file = transport::seal(&self.policy)?;
        let raw = file.as_raw_fd();

        let mut command = std::process::Command::new(current_exe);
        command.arg(HELPER_ARG).arg(raw.to_string());

        // The helper inherits `raw`; clearing `FD_CLOEXEC` in the child makes it
        // survive the `exec`. Moving `file` into the closure keeps the parent's
        // copy open until the `Command` is dropped (right after spawning), so
        // the descriptor is closed in the parent without leaking.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(raw, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = &file;
                Ok(())
            });
        }

        Ok(command)
    }

    /// Spawn the sandboxed command and return the child handle.
    pub fn spawn(&self) -> JailResult<std::process::Child> {
        let mut command = self.command()?;
        command.spawn().map_err(JailError::from)
    }

    /// Spawn the sandboxed command and wait for it to exit.
    pub fn run(&self) -> JailResult<std::process::ExitStatus> {
        self.spawn()?.wait().map_err(JailError::from)
    }

    /// Spawn the sandboxed command and capture its output.
    pub fn output(&self) -> JailResult<Output> {
        let mut command = self.command()?;
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.spawn()?.wait_with_output().map_err(JailError::from)
    }
}

impl From<Policy> for Jail {
    fn from(policy: Policy) -> Self {
        Self::new(policy)
    }
}
