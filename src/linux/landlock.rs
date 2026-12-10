//! Landlock filesystem confinement.
//!
//! Landlock is an allow-list: only paths present in `policy.rules` remain
//! reachable. Combined with the seccomp filter this gives filesystem
//! confinement without user namespaces, which is what makes it work on
//! distributions that restrict unprivileged `CLONE_NEWUSER`.

use landlock::{
    ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};

use crate::policy::Access as PolicyAccess;
use crate::{JailError, JailResult, Policy};

/// Newest ABI known to the `landlock` crate. `BestEffort` compatibility
/// silently drops access rights which the running kernel does not know, and a
/// check below rejects kernels where Landlock is entirely unavailable.
const REQUESTED_ABI: ABI = ABI::V10;

pub(crate) fn apply(policy: &Policy) -> JailResult<()> {
    let ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(REQUESTED_ABI))
        .map_err(|error| JailError::Setup(format!("landlock handle_access: {error}")))?
        .create()
        .map_err(|error| JailError::Setup(format!("landlock create: {error}")))?;

    let mut rules = Vec::with_capacity(policy.rules.len());
    for rule in &policy.rules {
        let access = access_fs(rule.access);
        if access.is_empty() {
            continue;
        }

        let fd = PathFd::new(&rule.path).map_err(|_| JailError::InvalidPath(rule.path.clone()))?;
        rules.push(Ok::<_, landlock::RulesetError>(PathBeneath::new(
            fd, access,
        )));
    }

    let ruleset = ruleset
        .add_rules(rules)
        .map_err(|error| JailError::Setup(format!("landlock add_rules: {error}")))?;

    let status = ruleset
        .restrict_self()
        .map_err(|error| JailError::Setup(format!("landlock restrict_self: {error}")))?;

    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(JailError::Unsupported(format!(
            "Landlock is not available on this kernel ({:?})",
            status.landlock
        )));
    }

    if !status.no_new_privs {
        return Err(JailError::Setup(
            "Landlock did not enable no_new_privs".into(),
        ));
    }

    Ok(())
}

fn access_fs(access: PolicyAccess) -> BitFlags<AccessFs> {
    let mut result = BitFlags::EMPTY;

    if access.read {
        result |= AccessFs::from_read(REQUESTED_ABI);
    }
    if access.execute {
        result |= AccessFs::Execute;
    }
    if access.write {
        result |= AccessFs::from_write(REQUESTED_ABI);
    }

    result
}
