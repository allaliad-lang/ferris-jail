//! End-to-end smoke tests for the helper protocol.
//!
//! This test binary doubles as its own sandbox helper. It runs `sh` commands
//! and asserts that the policy is actually enforced.

use std::path::Path;
use std::process::ExitCode;

use ferris_jail::{Backend, Jail, Network, Policy};

fn main() {
    if let Some(code) = ferris_jail::run_helper_if_requested() {
        std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
    }

    let mut failures = Vec::new();

    if !succeeds("echo sandbox-ok", Backend::Auto) {
        failures.push("a trivial command did not succeed");
    }

    let secret_dir = tempfile::tempdir().expect("temp directory");
    let secret = secret_dir.path().join("secret.txt");
    std::fs::write(&secret, "top-secret").expect("write secret");

    let read = format!("cat {}", secret.display());
    if succeeds(&read, Backend::Auto) {
        failures.push("a file outside the allow-list was readable");
    }

    let write = format!("echo compromised > {}", secret.display());
    if succeeds(&write, Backend::Auto) {
        failures.push("a file outside the allow-list was writable");
    }

    #[cfg(target_os = "linux")]
    {
        let network = "exec 3<>/dev/tcp/1.1.1.1/80";
        if succeeds(network, Backend::Auto) {
            failures.push("the network was reachable");
        }
    }

    if failures.is_empty() {
        println!("all sandbox checks passed");
        return;
    }

    for failure in failures {
        eprintln!("FAILED: {failure}");
    }
    std::process::exit(1);
}

fn succeeds(command: &str, backend: Backend) -> bool {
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

    match Jail::new(policy).spawn() {
        Ok(mut child) => child.wait().map(|status| status.success()).unwrap_or(false),
        Err(error) => {
            eprintln!("spawn failed: {error}");
            false
        }
    }
}
