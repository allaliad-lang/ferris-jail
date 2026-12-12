//! Run a real toolchain inside the sandbox.
//!
//! This is deliberately stricter than a shell builtin: the command goes
//! through the rustup shim, loads a toolchain, and prints a version. It also
//! replaces an earlier version of this test which ignored the exit status and
//! therefore passed even when the helper failed to install the sandbox.

use ferris_jail::{Jail, Policy};
use std::path::{Path, PathBuf};

fn main() {
    ferris_jail::init();

    let cargo = PathBuf::from(env!("CARGO"));
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cargo_home = cargo_home(&home);
    let rustup_home = rustup_home(&home);

    let mut policy = Policy::new(cargo.clone()).arg("--version");
    policy = policy.read_execute(cargo.parent().unwrap_or(Path::new("/")));

    if let Some(path) = &cargo_home {
        policy = policy.read_execute(path);
    }
    if let Some(path) = &rustup_home {
        policy = policy.read_execute(path);
    }

    for path in [
        "/usr",
        "/bin",
        "/lib",
        "/lib64",
        "/System",
        "/private/tmp",
        "/tmp",
    ] {
        if Path::new(path).exists() {
            policy = policy.read_execute(path);
        }
    }

    // Some toolchains consult the process table during startup.
    if Path::new("/proc").exists() {
        policy = policy.read("/proc");
    }

    // `getcwd` needs metadata access to the directory the child starts in.
    if let Ok(cwd) = std::env::current_dir() {
        policy = policy.read(cwd);
    }

    for path in [
        "/etc",
        "/private/etc",
        "/etc/ld.so.cache",
        "/etc/passwd",
        "/etc/group",
    ] {
        if Path::new(path).exists() {
            policy = policy.read(path);
        }
    }

    // Runtime libraries and `/dev/null` are needed by most processes.
    for path in ["/dev", "/sys"] {
        if Path::new(path).exists() {
            policy = policy.read_write(path);
        }
    }

    policy = policy
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env("LANG", "C");

    if let Some(home) = &home {
        policy = policy.env("HOME", home.to_string_lossy());
    }
    if let Some(path) = &cargo_home {
        policy = policy.env("CARGO_HOME", path.to_string_lossy());
    }
    if let Some(path) = &rustup_home {
        policy = policy.env("RUSTUP_HOME", path.to_string_lossy());
    }

    let output = Jail::new(policy)
        .output()
        .expect("cargo --version could not be started inside the sandbox");

    assert!(
        output.status.success(),
        "cargo --version failed inside the sandbox: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("cargo"),
        "unexpected cargo --version output: {:?}",
        output
    );
}

fn cargo_home(home: &Option<PathBuf>) -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|path| path.join(".cargo")))
}

fn rustup_home(home: &Option<PathBuf>) -> Option<PathBuf> {
    std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|path| path.join(".rustup")))
}
