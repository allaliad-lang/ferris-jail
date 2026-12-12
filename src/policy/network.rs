use serde::{Deserialize, Serialize};

/// Network policy for the sandboxed process.
///
/// On Linux, [`Network::Deny`] is enforced twice: the namespace backend also
/// creates a private network namespace ([`network_namespaces(7)`]), while
/// every Linux backend installs a seccomp rule which allows `socket(2)` only
/// for `AF_UNIX`. Local IPC (Unix sockets, pipes) stays available.
///
/// [`network_namespaces(7)`]: https://man7.org/linux/man-pages/man7/network_namespaces.7.html
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    /// Deny all socket creation for internet families.
    Deny,
    /// Leave networking untouched.
    Allow,
}

impl Network {
    /// Returns `true` if network is allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }
}
