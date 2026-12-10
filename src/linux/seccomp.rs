//! Seccomp system-call filtering.
//!
//! The filter is a denylist rather than the giant allow-list used by birdcage.
//! An allow-list silently breaks whenever libc or a toolchain starts using a
//! new syscall (`fchmodat2`, `map_shadow_stack`, ...). A short denylist of
//! genuinely dangerous operations is stable and still blocks the escape
//! primitives that matter when combined with Landlock / namespaces.
//!
//! Denied syscalls return `EPERM`; tools tend to handle `EPERM` better than a
//! confusing `ENOSYS`.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::{JailError, JailResult, Network, Policy};

#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;

/// Operations which can escape a Landlock/namespace sandbox or tamper with the
/// host kernel. None of them are needed by a build or shell command.
const DENIED_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_setns,
    libc::SYS_unshare,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_iopl,
    libc::SYS_ioperm,
    libc::SYS_syslog,
    libc::SYS_quotactl,
];

pub(crate) fn apply(policy: &Policy) -> JailResult<()> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    // An empty rule list means "match every invocation" in seccompiler.
    for syscall in DENIED_SYSCALLS {
        rules.insert(*syscall as i64, Vec::new());
    }

    if policy.network == Network::Deny {
        let socket_rules = vec![
            family_rule(libc::AF_INET as u64)?,
            family_rule(libc::AF_INET6 as u64)?,
            family_rule(libc::AF_PACKET as u64)?,
        ];
        rules.insert(libc::SYS_socket as i64, socket_rules);
    }

    let filter = SeccompFilter::new(
        rules,
        // Default action for syscalls which are not listed: allow.
        SeccompAction::Allow,
        // Action for matching denylist entries.
        SeccompAction::Errno(libc::EPERM as u32),
        ARCH,
    )
    .map_err(|error| JailError::Setup(format!("seccomp filter: {error}")))?;

    let program: BpfProgram = filter
        .try_into()
        .map_err(|error| JailError::Setup(format!("seccomp compile: {error}")))?;

    seccompiler::apply_filter(&program)
        .map_err(|error| JailError::Setup(format!("seccomp apply: {error}")))?;

    Ok(())
}

fn family_rule(domain: u64) -> JailResult<SeccompRule> {
    let condition = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, domain)
        .map_err(|error| JailError::Setup(format!("seccomp condition: {error}")))?;

    SeccompRule::new(vec![condition])
        .map_err(|error| JailError::Setup(format!("seccomp rule: {error}")))
}
