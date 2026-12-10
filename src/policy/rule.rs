use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::Access;

/// A single path rule.
///
/// ## Example
///
/// ```mock
/// Rule {
///     path: "/home/user/dev/ferris-jail/",
///     access: Access::Read,
/// }
/// ```
///
/// Used by [`Policy`](`super::Policy`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub path: PathBuf,
    pub access: Access,
}

impl Rule {
    pub fn new(path: impl Into<PathBuf>, access: Access) -> Self {
        Self {
            path: path.into(),
            access,
        }
    }
}
