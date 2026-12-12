//! Seccomp system-call filtering.
//!
//! The filter is a denylist rather than the giant allow-list used by birdcage.
//! An allow-list silently breaks whenever libc or a toolchain starts using a
//! new syscall (`fchmodat2`, `map_shadow_stack`, ...). A short denylist of
//! dangerous operations is stable and still blocks the escape
//! primitives that matter when combined with Landlock / namespaces. Network
//! denial is the exception: it is an allow-list on `socket` families, so a
//! family we do not know about cannot slip through.
//!
//! Denied syscalls return `EPERM`; tools tend to handle `EPERM` better than a
//! confusing `ENOSYS`.
//!
//! References:
//! - [`seccomp(2)`](https://man7.org/linux/man-pages/man2/seccomp.2.html)
//! - [`socket(2)`](https://man7.org/linux/man-pages/man2/socket.2.html)
//! - [Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)
//! - [`seccompiler`](https://docs.rs/seccompiler/)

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
        rules.insert(*syscall, Vec::new());
    }

    if policy.network == Network::Deny {
        // Allow-list rather than a denylist: only local IPC sockets may be
        // created. Any other family, including ones this crate does not know
        // about (`AF_VSOCK`, `AF_SMC`, `AF_NETLINK`, ...), is denied, so the
        // policy cannot be silently weakened by a family we forgot to list.
        let rule = not_family_rule(libc::AF_UNIX)?;
        rules.insert(libc::SYS_socket, vec![rule]);
    }

    let filter = SeccompFilter::new(
        rules,
        // Default action for syscalls which are not listed: allow.
        SeccompAction::Allow,
        // Action for matching rules.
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

fn not_family_rule(domain: libc::c_int) -> JailResult<SeccompRule> {
    let condition =
        SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, domain as u64)
            .map_err(|error| JailError::Setup(format!("seccomp condition: {error}")))?;

    SeccompRule::new(vec![condition])
        .map_err(|error| JailError::Setup(format!("seccomp rule: {error}")))
}
