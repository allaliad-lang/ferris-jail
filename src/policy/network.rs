use serde::{Deserialize, Serialize};

/// Network policy for the sandboxed process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    /// Deny all socket creation for internet families.
    Deny,
    /// Leave networking untouched.
    Allow,
}
