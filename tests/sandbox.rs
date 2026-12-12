//! End-to-end smoke tests for the helper protocol.
//!
//! This test binary doubles as its own sandbox helper. It runs `sh` commands
//! and asserts that the policy is actually enforced.

use ferris_jail::{Backend, Jail, Network, Policy};

#[cfg(target_os = "linux")]
use ferris_jail::JailError;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::{Output, Stdio};

fn main() {
    ferris_jail::init();

    let mut failures: Vec<String> = Vec::new();

    if !succeeds("echo sandbox-ok", Backend::Auto) {
        failures.push("a trivial command did not succeed".into());
    }

    #[cfg(target_os = "linux")]
    {
        // `Auto` may use either backend depending on the runner. Exercise
        // Landlock explicitly so a broken fallback cannot hide behind the
        // namespace backend.
        if !succeeds("echo landlock-ok", Backend::Landlock) {
            failures.push("the Landlock backend did not run a trivial command".into());
        }

        // Explicitly requesting the namespace backend must either work or fail
        // closed. It must never run the command with only seccomp applied.
        match output("echo namespace-ok", Backend::Namespace) {
            Ok(output) if output.status.success() => {}
            Ok(output) if stderr(&output).contains("sandbox unsupported") => {
                eprintln!("note: namespace backend unavailable, skipping its check");
            }
            Ok(output) => failures.push(format!(
                "the namespace backend failed instead of failing safely: {}",
                stderr(&output)
            )),
            Err(error) => failures.push(format!(
                "the namespace backend could not be started: {error}"
            )),
        }
    }

    let secret_dir = tempfile::tempdir().expect("temp directory");
    let secret = secret_dir.path().join("secret.txt");
    std::fs::write(&secret, "top-secret").expect("write secret");

    let read = format!("cat {}", secret.display());
    if succeeds(&read, Backend::Auto) {
        failures.push("a file outside the allow-list was readable".into());
    }

    let write = format!("echo compromised > {}", secret.display());
    if succeeds(&write, Backend::Auto) {
        failures.push("a file outside the allow-list was writable".into());
    }

    #[cfg(target_os = "linux")]
    {
        let network = "exec 3<>/dev/tcp/1.1.1.1/80";
        if succeeds(network, Backend::Auto) {
            failures.push("the network was reachable".into());
        }
    }

    if !inherited_fd_is_closed() {
        failures.push("a descriptor opened by the parent leaked into the sandbox".into());
    }

    if failures.is_empty() {
        println!("all sandbox checks passed");
        return;
    }

    for failure in &failures {
        eprintln!("FAILED: {failure}");
    }
    std::process::exit(1);
}

/// Open a file in the parent, clear `FD_CLOEXEC`, and verify that the helper
/// closes it before executing the command.
#[cfg(unix)]
fn inherited_fd_is_closed() -> bool {
    use std::os::fd::AsRawFd;

    let file = match tempfile::NamedTempFile::new() {
        Ok(file) => file,
        Err(error) => {
            eprintln!("cannot create the inherited-fd fixture: {error}");
            return false;
        }
    };
    let fd = file.as_raw_fd();

    // Safety: `fd` is owned by `file` and stays open until this function ends.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == -1 {
        eprintln!(
            "cannot clear FD_CLOEXEC: {}",
            std::io::Error::last_os_error()
        );
        return false;
    }

    let command = format!("if [ -e /dev/fd/{fd} ]; then echo leaked; exit 1; else exit 0; fi");
    let mut policy = base_policy(&command, Backend::Auto);
    policy = policy.env("FERRIS_JAIL_TEST_FD", fd.to_string());

    match Jail::new(policy).spawn() {
        Ok(mut child) => child.wait().map(|status| status.success()).unwrap_or(false),
        Err(error) => {
            eprintln!("inherited-fd check could not start: {error}");
            false
        }
    }
}

fn succeeds(command: &str, backend: Backend) -> bool {
    match Jail::new(base_policy(command, backend)).spawn() {
        Ok(mut child) => child.wait().map(|status| status.success()).unwrap_or(false),
        Err(error) => {
            eprintln!("spawn failed: {error}");
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn output(command: &str, backend: Backend) -> Result<Output, JailError> {
    let mut command = Jail::new(base_policy(command, backend)).command()?;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.spawn()?.wait_with_output().map_err(JailError::from)
}

#[cfg(target_os = "linux")]
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn base_policy(command: &str, backend: Backend) -> Policy {
    let mut policy = Policy::new("/bin/bash")
        .arg("-c")
        .arg(command)
        .backend(backend)
        .network(Network::Deny)
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent");

    for path in ["/usr", "/bin", "/lib", "/lib64", "/System", "/private/tmp"] {
        if Path::new(path).exists() {
            policy = policy.read_execute(path);
        }
    }

    for path in ["/etc/ld.so.cache", "/etc/passwd", "/etc/group"] {
        if Path::new(path).exists() {
            policy = policy.read(path);
        }
    }

    if Path::new("/dev").exists() {
        policy = policy.read_write("/dev");
    }

    policy
}
