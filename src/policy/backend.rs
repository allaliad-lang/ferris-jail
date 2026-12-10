use serde::{Deserialize, Serialize};

/// Which OS mechanism should confine the child.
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
