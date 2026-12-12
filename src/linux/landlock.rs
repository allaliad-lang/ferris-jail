//! Landlock filesystem confinement.
//!
//! Landlock is an allow-list: only paths present in `policy.rules` remain
//! reachable. Combined with the seccomp filter this gives filesystem
//! confinement without user namespaces, which is what makes it work on
//! distributions that restrict unprivileged `CLONE_NEWUSER`.
//!
//! References:
//! - [Landlock userspace API](https://docs.kernel.org/userspace-api/landlock.html)
//! - [`landlock_create_ruleset(2)`](https://man7.org/linux/man-pages/man2/landlock_create_ruleset.2.html)
//! - [`landlock_restrict_self(2)`](https://man7.org/linux/man-pages/man2/landlock_restrict_self.2.html)

use landlock::{
    ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};

use crate::policy::Access as PolicyAccess;
use crate::{JailError, JailResult, Policy};

/// Apply the policy as a Landlock ruleset and restrict the helper.
///
/// The ruleset is built with [`CompatLevel::HardRequirement`] and the ABI the
/// kernel actually implements, so an unsupported right is an error instead of
/// a silently weaker sandbox.
pub(crate) fn apply(policy: &Policy) -> JailResult<()> {
    // Query the ABI the running kernel actually supports. Requesting rights
    // from a newer ABI under `BestEffort` makes Landlock silently drop them,
    // which weakens the policy. Pinning the request to the effective ABI and
    // requiring full enforcement keeps the sandbox fail-closed.
    let abi = current_abi()?;

    let ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|error| JailError::Setup(format!("landlock handle_access: {error}")))?
        .create()
        .map_err(|error| JailError::Setup(format!("landlock create: {error}")))?;

    let mut rules = Vec::with_capacity(policy.rules.len());

    for rule in &policy.rules {
        let is_dir = std::fs::metadata(&rule.path)
            .map_err(|_| JailError::InvalidPath(rule.path.clone()))?
            .is_dir();
        let access = access_fs(rule.access, abi, is_dir);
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

    // `HardRequirement` should make this unreachable, but check explicitly:
    // a partially enforced ruleset must never be treated as success.
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(JailError::Unsupported(format!(
            "Landlock could not enforce every requested access right ({:?}, {:?})",
            status.ruleset, status.landlock
        )));
    }

    if !status.no_new_privs {
        return Err(JailError::Setup(
            "Landlock did not enable no_new_privs".into(),
        ));
    }

    Ok(())
}

/// Query the Landlock ABI supported by the running kernel.
///
/// The `landlock` crate keeps its runtime detection private, so this calls
/// `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`
/// directly, as documented in `landlock(2)`.
fn current_abi() -> JailResult<ABI> {
    /// `LANDLOCK_CREATE_RULESET_VERSION` from the kernel UAPI; `libc` does not
    /// export it.
    const CREATE_RULESET_VERSION: libc::c_ulong = 1;

    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0 as libc::c_ulong,
            CREATE_RULESET_VERSION,
        )
    };

    if version < 0 {
        let error = std::io::Error::last_os_error();
        return Err(JailError::Unsupported(format!(
            "cannot query the Landlock ABI: {error}"
        )));
    }

    match ABI::from(version as i32) {
        ABI::Unsupported => Err(JailError::Unsupported(
            "this kernel does not support Landlock".into(),
        )),
        abi => Ok(abi),
    }
}

fn access_fs(access: PolicyAccess, abi: ABI, is_dir: bool) -> BitFlags<AccessFs> {
    let mut result = BitFlags::EMPTY;

    if access.read {
        result |= AccessFs::from_read(abi);
    }
    if access.execute {
        result |= AccessFs::Execute;
    }
    if access.write {
        result |= AccessFs::from_write(abi);
    }

    // `from_read` includes `ReadDir` and `from_write` includes directory-only
    // rights such as `MakeDir`/`RemoveDir`. Landlock rejects those on a rule
    // whose path is a regular file ("incompatible directory-only
    // access-rights"), so intersect non-directory rules with the file subset.
    // See <https://docs.kernel.org/userspace-api/landlock.html#access-rights>.
    if !is_dir {
        result &= AccessFs::from_file(abi);
    }

    result
}
