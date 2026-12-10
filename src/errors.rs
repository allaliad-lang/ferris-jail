use std::error::Error as StdError;
use std::fmt::{self, Formatter};
use std::io::Error as IoError;
use std::path::PathBuf;

pub type JailResult<T> = Result<T, JailError>;

/// Errors raised while building a policy, applying it, or launching the
/// sandboxed process.
///
/// Every failure is fatal for the sandboxed command: the helper exits non-zero
/// instead of running the command without restrictions.
#[derive(Debug)]
pub enum JailError {
    /// A rule points at a path which cannot be used.
    InvalidPath(PathBuf),

    /// Serialization or deserialization of the policy failed.
    Policy(String),

    /// The current platform/kernel does not provide the requested mechanism.
    Unsupported(String),

    /// A backend failed while applying the policy.
    Setup(String),

    Io(IoError),
}

impl StdError for JailError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl fmt::Display for JailError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(f, "invalid sandbox path `{}`", path.display()),
            Self::Policy(message) => write!(f, "invalid sandbox policy: {message}"),
            Self::Unsupported(message) => write!(f, "sandbox unsupported: {message}"),
            Self::Setup(message) => write!(f, "sandbox setup failed: {message}"),
            Self::Io(error) => write!(f, "sandbox I/O error: {error}"),
        }
    }
}

impl From<IoError> for JailError {
    fn from(error: IoError) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for JailError {
    fn from(error: serde_json::Error) -> Self {
        Self::Policy(error.to_string())
    }
}
