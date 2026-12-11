//! What a backend (together with the always-applied seccomp filter) can
//! enforce.

use super::restrictions::Restrictions;
use crate::{JailError, JailResult, Policy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Capabilities {
    filesystem: bool,
    network: bool,
}

impl Capabilities {
    /// User + mount namespaces, plus seccomp.
    pub(crate) const NAMESPACE: Self = Self {
        filesystem: true,
        network: true,
    };

    /// Landlock confines the filesystem; network isolation is provided by the
    /// seccomp filter which is applied for every backend.
    pub(crate) const LANDLOCK_FALLBACK: Self = Self {
        filesystem: true,
        network: true,
    };

    /// Refuse to run if any requested restriction would be weakened.
    pub(crate) fn ensure_covers(self, policy: &Policy, backend: &str) -> JailResult<()> {
        let required = Restrictions::of(policy);
        let missing: Vec<&str> = [
            (required.filesystem && !self.filesystem, "filesystem"),
            (required.network && !self.network, "network"),
        ]
        .into_iter()
        .filter_map(|(missing, name)| missing.then_some(name))
        .collect();

        if missing.is_empty() {
            Ok(())
        } else {
            Err(JailError::Unsupported(format!(
                "{backend} cannot enforce requested {} isolation; refusing to weaken the policy",
                missing.join(" and ")
            )))
        }
    }
}
