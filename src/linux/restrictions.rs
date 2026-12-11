//! Restrictions a policy asks a Linux backend to enforce.
//!
//! Kept separate from [`super::capabilities::Capabilities`] so the mapping from
//! a [`Policy`] to the guarantees it needs is explicit: adding a new
//! restriction or a new [`Network`] variant forces the match below to be
//! updated instead of silently defaulting to "supported".

use crate::{Network, Policy};

/// The guarantees a policy requires from its backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Restrictions {
    pub(crate) filesystem: bool,
    pub(crate) network: bool,
}

impl Restrictions {
    pub(crate) fn of(policy: &Policy) -> Self {
        Self {
            // Every Linux backend must confine the filesystem.
            filesystem: true,
            network: match policy.network {
                Network::Allow => false,
                Network::Deny => true,
            },
        }
    }
}
