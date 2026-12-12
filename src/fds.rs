//! Close descriptors inherited from the host before executing the target.
//!
//! The helper is a re-exec of the host binary, so it inherits every
//! non-`FD_CLOEXEC` descriptor the host had open. Executing the sandboxed
//! command without closing them would let it use an inherited socket even when
//! the policy asks for network isolation, or write through an inherited file
//! descriptor which is outside the file allow-list. Neither Landlock nor
//! Seatbelt revokes access through already-open descriptors, so the only
//! fail-closed option is to close them.
//!
//! References:
//! - [`close_range(2)`](https://man7.org/linux/man-pages/man2/close_range.2.html)
//! - [`close(2)`](https://man7.org/linux/man-pages/man2/close.2.html)
//! - [`fcntl(2)`](https://man7.org/linux/man-pages/man2/fcntl.2.html)
//! - [`execve(2)`](https://man7.org/linux/man-pages/man2/execve.2.html)

use crate::JailResult;

/// Descriptors 0, 1 and 2 are stdio and stay open.
const FIRST_INHERITED_FD: libc::c_int = 3;

/// Close every descriptor at or above [`FIRST_INHERITED_FD`].
///
/// Runs immediately before `exec`, once the policy descriptor has been read
/// and closed and the sandbox has been installed.
pub(crate) fn close_inherited() -> JailResult<()> {
    #[cfg(target_os = "linux")]
    if let Some(result) = close_range() {
        return result;
    }

    close_one_by_one();

    Ok(())
}

/// `close_range(2)` is Linux 5.9+. Older kernels (and macOS) fall back to a
/// loop, which is slower but equally effective.
#[cfg(target_os = "linux")]
fn close_range() -> Option<JailResult<()>> {
    let result = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            FIRST_INHERITED_FD as libc::c_ulong,
            u32::MAX as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };

    if result == 0 {
        return Some(Ok(()));
    }

    let error = std::io::Error::last_os_error();

    match error.raw_os_error() {
        // Fall back when the syscall is not implemented.
        Some(libc::ENOSYS) => None,
        // `EINVAL` means the kernel rejected the range/flags: fall back rather
        // than leaving descriptors open.
        Some(libc::EINVAL) => None,
        _ => Some(Err(crate::JailError::Setup(format!(
            "close_range failed: {error}"
        )))),
    }
}

fn close_one_by_one() {
    let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let max = if max <= 0 { 1024 } else { max as libc::c_int };

    for fd in FIRST_INHERITED_FD..max {
        // Closing an unused descriptor just returns `EBADF`; ignore it.
        unsafe {
            libc::close(fd);
        }
    }
}
