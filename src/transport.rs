//! Hand the serialized policy to the helper through an anonymous file
//! descriptor.
//!
//! The parent serializes the [`Policy`] into an anonymous, seekable,
//! memory-backed file and passes the descriptor number on the helper command
//! line. Nothing is ever written to a path: on Linux this is a `memfd`, on
//! macOS it is a POSIX shared-memory object which is unlinked immediately.
//! This keeps the crate free of global counters and temporary-file cleanup.
//!
//! References:
//! - [`memfd_create(2)`](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
//! - [`shm_open(3)`](https://man7.org/linux/man-pages/man3/shm_open.3.html)
//! - [`mmap(2)`](https://man7.org/linux/man-pages/man2/mmap.2.html)
//! - [`fcntl(2)`](https://man7.org/linux/man-pages/man2/fcntl.2.html)

use std::fs::File;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

use crate::{JailError, JailResult, Policy};

/// Serialize `policy` into an anonymous file descriptor positioned at 0.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn seal(policy: &Policy) -> JailResult<File> {
    const HEADER: usize = size_of::<u64>();

    let payload = serde_json::to_vec(policy)?;
    let len = HEADER + payload.len();
    let fd = anonymous_fd()?;

    // Safety: `anonymous_fd` returns a valid, owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    file.set_len(len as u64)?;

    // POSIX shared memory on macOS cannot be read/written with `read`/`write`
    // (it fails with ENXIO); it must be mapped. Linux `memfd` accepts both,
    // so we use `mmap` uniformly.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error().into());
    }

    let target = ptr.cast::<u8>();

    unsafe {
        // A fixed-size header stores the real payload length: the mapped region
        // may be page-rounded, so the helper cannot rely on `fstat`.
        std::ptr::copy_nonoverlapping(
            (payload.len() as u64).to_le_bytes().as_ptr(),
            target,
            HEADER,
        );
        std::ptr::copy_nonoverlapping(payload.as_ptr(), target.add(HEADER), payload.len());
        libc::msync(ptr, len, libc::MS_SYNC);
        libc::munmap(ptr, len);
    }

    Ok(file)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn seal(_policy: &Policy) -> JailResult<File> {
    Err(JailError::Unsupported(
        "ferris-jail only supports Linux and macOS".into(),
    ))
}

/// Read the policy from the inherited descriptor, then close it.
///
/// The [`File`] is dropped (closing the descriptor) before the policy is
/// returned, so the sandboxed command never inherits it.
pub(crate) fn unseal(fd: RawFd) -> JailResult<Policy> {
    const HEADER: usize = size_of::<u64>();

    if fd < 3 {
        return Err(JailError::Policy(format!(
            "refusing to read the policy from reserved descriptor {fd}"
        )));
    }

    // Safety: the helper received this descriptor from its parent and owns it.
    let file = unsafe { File::from_raw_fd(fd) };
    let len = usize::try_from(file.metadata()?.len())
        .map_err(|_| JailError::Policy("policy descriptor is too large".into()))?;

    if len < HEADER {
        return Err(JailError::Policy("empty policy descriptor".into()));
    }

    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            // macOS only supports `MAP_SHARED` for POSIX shared memory.
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };

    if ptr == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error().into());
    }

    let parsed = {
        let base = ptr.cast::<u8>() as *const u8;
        let mut header = [0u8; HEADER];
        unsafe {
            std::ptr::copy_nonoverlapping(base, header.as_mut_ptr(), HEADER);
        }
        let payload_len = u64::from_le_bytes(header) as usize;
        if payload_len > len - HEADER {
            Err(JailError::Policy(
                "policy descriptor declares an invalid length".into(),
            ))
        } else {
            let bytes = unsafe { std::slice::from_raw_parts(base.add(HEADER), payload_len) };
            serde_json::from_slice::<Policy>(bytes).map_err(JailError::from)
        }
    };

    // Always unmap before returning.
    unsafe {
        libc::munmap(ptr, len);
    }

    let policy = parsed?;
    policy.validate()?;
    Ok(policy)
}

/// Create an anonymous, seekable, memory-backed file descriptor.
#[cfg(target_os = "linux")]
fn anonymous_fd() -> JailResult<RawFd> {
    let name = c"ferris-jail-policy";
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC as libc::c_uint) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure_high(fd)
}

/// Create an anonymous, seekable, memory-backed file descriptor.
///
/// macOS has no `memfd`, so we create a POSIX shared-memory object and unlink
/// it immediately: it stays valid through the descriptor but has no name.
#[cfg(target_os = "macos")]
fn anonymous_fd() -> JailResult<RawFd> {
    use std::ffi::CString;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);

    let pid = std::process::id();

    // macOS limits shared-memory names to `PSHMNAMLEN` (31) characters, so the
    // suffix is packed from the pid and the low 64 bits of the clock. The
    // attempt number disambiguates the (astronomically unlikely) collision.
    let stamp = (nanos & u64::MAX as u128) as u64;

    for attempt in 0..32 {
        let name = format!("/fj{pid:x}{stamp:x}{attempt:x}");
        let name = CString::new(name)
            .map_err(|_| JailError::Policy("invalid shared-memory name".into()))?;
        let fd = unsafe {
            libc::shm_open(
                name.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            // Unlink right away: the object is anonymous from now on and the
            // descriptor is the only reference.
            unsafe {
                libc::shm_unlink(name.as_ptr());
            }
            return ensure_high(fd);
        }

        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(error.into());
        }
    }

    Err(JailError::Setup(
        "cannot create an anonymous shared-memory object".into(),
    ))
}

/// Keep the policy descriptor out of the 0/1/2 range so it cannot collide with
/// stdio when the parent's standard streams are closed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ensure_high(fd: RawFd) -> JailResult<RawFd> {
    if fd >= 3 {
        return Ok(fd);
    }

    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };

    let error = std::io::Error::last_os_error();

    unsafe {
        libc::close(fd);
    }

    if duplicated == -1 {
        return Err(error.into());
    }

    Ok(duplicated)
}
