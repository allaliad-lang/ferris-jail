//! What a backend (together with the always-applied seccomp filter) can
//! enforce.
//!
//! The `Auto` backend may fall back from namespaces to Landlock, but only when
//! the fallback still covers every restriction the policy asked for. This
//! module is the single place which decides that, so a backend can never
//! silently run a weaker policy.
//!
//! References:
//! - [`landlock(7)`](https://man7.org/linux/man-pages/man7/landlock.7.html)
//! - [`namespaces(7)`](https://man7.org/linux/man-pages/man7/namespaces.7.html)
//! - [`user_namespaces(7)`](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
//! - [`seccomp(2)`](https://man7.org/linux/man-pages/man2/seccomp.2.html)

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
