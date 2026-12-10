//! Manual smoke test: `cargo run --example smoke -- 'echo hello'`.
//!
//! The example binary doubles as the sandbox helper. In helper mode the first
//! argument is consumed by `run_helper_if_requested`, so this `main` never
//! reaches the argument parsing code.

use std::process::ExitCode;

use ferris_jail::{Backend, Jail, Network, Policy};

fn main() {
    if let Some(code) = ferris_jail::run_helper_if_requested() {
        std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
    }

    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "echo hello".to_string());
    let backend = match args.next().as_deref() {
        Some("landlock") => Backend::Landlock,
        Some("namespace") => Backend::Namespace,
        Some("trusted") => Backend::Trusted,
        _ => Backend::Auto,
    };

    let mut policy = Policy::new("/bin/bash")
        .arg("-c")
        .arg(command)
        .backend(backend)
        .network(Network::Deny)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", "/tmp")
        .read_write("/tmp")
        .read("/etc")
        .read("/proc")
        .read_write("/dev");

    for path in ["/usr", "/bin", "/lib", "/lib64"] {
        if std::path::Path::new(path).exists() {
            policy = policy.read_execute(path);
        }
    }

    let mut child = match Jail::new(policy).spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("spawn failed: {error}");
            std::process::exit(1);
        }
    };

    match child.wait() {
        Ok(status) => {
            println!("status: {status}");
            std::process::exit(status.code().unwrap_or(1));
        }
        Err(error) => {
            eprintln!("wait failed: {error}");
            std::process::exit(1);
        }
    }
}
