//! Asynchronous smoke test for the `macro` feature.
//!
//! `#[ferris_jail::main]` inserts `init()` in a *synchronous* wrapper, so the
//! sandbox is installed before Tokio spawns any worker thread.
//!
//! ```text
//! cargo run --features macro --example macro_async -- 'echo hello'
//! ```

use ferris_jail::{Backend, Jail, Network, Policy};

#[ferris_jail::main]
#[tokio::main]
async fn main() {
    let command = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "echo async-ok".to_string());

    let mut policy = Policy::new("/bin/bash")
        .arg("-c")
        .arg(command)
        .backend(Backend::Auto)
        .network(Network::Deny)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", "/tmp")
        .read_write("/tmp")
        .read_write("/dev");

    for path in ["/usr", "/bin", "/lib", "/lib64", "/System"] {
        if std::path::Path::new(path).exists() {
            policy = policy.read_execute(path);
        }
    }

    let command = Jail::new(policy).command().expect("sandbox setup failed");
    let status = tokio::process::Command::from(command)
        .status()
        .await
        .expect("cannot run the sandboxed command");

    println!("status: {status}");
    std::process::exit(status.code().unwrap_or(1));
}
