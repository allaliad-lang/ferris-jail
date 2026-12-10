//! Synchronous smoke test for the `macro` feature.
//!
//! ```text
//! cargo run --features macro --example macro -- 'echo hello'
//! ```

use ferris_jail::{Backend, Jail, Network, Policy};

#[ferris_jail::main]
fn main() {
    let command = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "echo hello".to_string());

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

    let status = Jail::new(policy)
        .run()
        .expect("cannot run the sandboxed command");
    std::process::exit(status.code().unwrap_or(1));
}
