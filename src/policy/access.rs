use serde::{Deserialize, Serialize};

/// Filesystem rights granted to a sandboxed path.
///
/// Landlock and Seatbelt are allow-list models: rights not listed here are
/// denied. `write` implies `read` because most tools cannot write a file they
/// cannot read back.
///
/// The bits map to Landlock access rights: `read` covers `ReadFile`/`ReadDir`,
/// `execute` covers `Execute`, and `write` covers `WriteFile`, `Truncate` and
/// the `Make*`/`Remove*` rights. Directory-only rights are automatically
/// removed for rules which point at a regular file.
///
/// See [Landlock access rights](https://docs.kernel.org/userspace-api/landlock.html#access-rights).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Access {
    /// No access at all.
    pub const NONE: Self = Self {
        read: false,
        write: false,
        execute: false,
    };

    /// Read-only
    pub const READ: Self = Self {
        read: true,
        write: false,
        execute: false,
    };

    /// Enables `read` and `write`
    pub const WRITE: Self = Self {
        read: true,
        write: true,
        execute: false,
    };

    /// Enables `read` and `execute`
    pub const EXECUTE: Self = Self {
        read: true,
        write: false,
        execute: true,
    };

    /// Enables `read` and `write` (just like [`WRITE`](`Access::WRITE`))
    ///
    /// The only difference with [`WRITE`](`Access::WRITE`) is the name.
    pub const READ_WRITE: Self = Self::WRITE;

    /// Enables `read` and `execute` (just like [`EXECUTE`](`Access::EXECUTE`))
    ///
    /// The only difference with [`EXECUTE`](`Access::EXECUTE`) is the name.
    pub const READ_EXECUTE: Self = Self::EXECUTE;

    /// Enables `read`, `write` and `execute`
    pub const ALL: Self = Self {
        read: true,
        write: true,
        execute: true,
    };

    pub fn is_empty(self) -> bool {
        !self.read && !self.write && !self.execute
    }

    pub fn union(self, other: Self) -> Self {
        Self {
            read: self.read || other.read,
            write: self.write || other.write,
            execute: self.execute || other.execute,
        }
    }
}
