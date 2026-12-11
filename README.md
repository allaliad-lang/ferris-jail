# ferris-jail

A small process sandbox for Linux and macOS.

<div align="center">
  <img src="./assets/ferris-with-his-jail.svg" alt="ferris with his jail" width="500">
</div>

> [!NOTE]
> `ferris-jail` was inspired by [`birdcage`](`https://github.com/phylum-dev/birdcage`)

> [!WARNING]
> `ferris-jail` is not audited, and is still in development. Use it carefully.


## Usage

With the optional `macro` feature:

```toml
ferris-jail = { version = "0.1", features = ["macro"] }
```

```rust
use ferris_jail::{Jail, Policy};

#[ferris_jail::main]
fn main() {
    let status = Jail::new(
        Policy::new("/bin/bash")
            .args(["-c", "cargo test"])
            .cwd("/path/to/project")
            .read_write("/path/to/project")
            .read_execute("/usr"),
    )
    .run()
    .expect("sandbox setup failed");

    assert!(status.success());
}
```

Without the feature, call `ferris_jail::init()` first, before any thread is
spawned:

```rust
use ferris_jail::{Jail, Policy};

fn main() {
    ferris_jail::init();

    let policy = Policy::new("/bin/bash")
        .args(["-c", "cargo test"])
        .cwd("/path/to/project")
        .read_write("/path/to/project")
        .read_execute("/usr");

    let status = Jail::new(policy).run().expect("sandbox setup failed");
    assert!(status.success());
}
```

For the common `bash -c` case, `Jail::shell("cargo test")` builds the policy
for you, and `Jail` re-exposes the rule builders:

```rust
use ferris_jail::Jail;

fn main() {
    ferris_jail::init();

    let status = Jail::shell("cargo test")
        .cwd("/path/to/project")
        .read_write("/path/to/project")
        .read_execute("/usr")
        .run()
        .expect("sandbox setup failed");

    assert!(status.success());
}
```

`#[ferris_jail::main]` also works on `async fn main`: it generates a synchronous wrapper that calls `init()` *before* the runtime starts, so the sandbox is never installed from a multithreaded process.

For async applications that drive the child themselves, build the command and
convert it:

```rust
let command = Jail::new(policy).command()?;
let child = tokio::process::Command::from(command)
    .kill_on_drop(true)
    .spawn()?;
```

The policy is passed to the helper through an anonymous in-memory file
descriptor (`memfd` on Linux, unlinked POSIX shared memory on macOS), so no
temporary file is created.

## Linux backends

| Backend | Requirements | Isolation |
| --- | --- | --- |
| `Backend::Landlock` | Linux 5.13+ with Landlock enabled | filesystem + seccomp |
| `Backend::Namespace` | unprivileged user namespaces | filesystem, IPC, UTS, optional network + seccomp |
| `Backend::Auto` | tries namespaces, falls back to Landlock | best available |

`Backend::Auto` falls back to Landlock when the user namespace cannot be created (for example Ubuntu 24.04's AppArmor restriction). Failures *after* mount setup has started are fatal.

## Known limitations

- Landlock is an allow-list and cannot deny a single file inside an allowed
  directory. Do not allow `$HOME`; remap `HOME` to a private directory instead.

- `RLIMIT_NPROC` is per-UID and unreliable on a desktop use cgroups v2 for a
  hard fork limit.

- The helper closes every inherited descriptor above stdio before `exec`.
  A sandboxed command cannot use files or sockets which the host already had
  open, since neither Landlock nor Seatbelt revokes access through open
  descriptors.

- The namespace backend does not create a PID namespace, so a sandboxed process
  sees the host's `/proc`, can still signal other processes owned by the same
  user, and the sandbox cannot mount a fresh procfs. The filesystem and network
  are isolated, but processes are not. Run sandboxed commands in an environment
  where that matters.

- macOS `sandbox_init` is deprecated by Apple but remains functional.

- Landlock cannot restrict UDP or DNS, so `Network::Deny` is enforced by
  seccomp: `socket` is denied for every family except `AF_UNIX`, and inherited
  sockets are closed. This also covers families such as `AF_VSOCK` or
  `AF_NETLINK` which a denylist would miss.

## License

`ferris-jail` is licensed under [`Apache 2.0`](./LICENCE-APACHE) and [`CeCILL-B`](./LICENSE-CECILL-B-EN). Choose the one that best fits your needs.