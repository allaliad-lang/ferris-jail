use serde::{Deserialize, Serialize};

/// Which OS mechanism should confine the child.
///
/// See the crate-level [platform mechanisms](crate#platform-mechanisms) table
/// for what each backend enforces.
///
/// References:
/// - [Landlock userspace API](https://docs.kernel.org/userspace-api/landlock.html)
/// - [`namespaces(7)`](https://man7.org/linux/man-pages/man7/namespaces.7.html)
/// - [`sandbox_init(3)`](https://www.unix.com/man-page/osx/3/sandbox_init/)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// Pick the best available backend. Never silently runs unsandboxed.
    Auto,

    /// Linux: Landlock + seccomp.
    Landlock,

    /// Linux: user + mount namespaces, plus seccomp.
    Namespace,

    /// macOS: Seatbelt (`sandbox_init`).
    Seatbelt,

    #[cfg(debug_assertions)]
    /// Explicitly disable OS confinement. Only for tests and local debugging.
    Trusted,
}
