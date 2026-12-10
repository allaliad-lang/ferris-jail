# ferris-jail

A small process sandbox for Linux and macOS.

`ferris-jail` is used by [GCode](`https://github.com/VRAM-RAM/gcode`) to run a real `bash` without giving the model unrestricted access to your machine.

<div align="center">
  <img src="./assets/ferris-with-his-jail.svg" alt="ferris with his jail" width="500">
</div>

> [!NOTE]
> `ferris-jail` was inspired by [`birdcage`](`https://github.com/phylum-dev/birdcage`)

## Usage

```rust
use ferris_jail::{Jail, Network, Policy};

fn main() {
    if let Some(code) = ferris_jail::run_helper_if_requested() {
        std::process::exit(if code == std::process::ExitCode::SUCCESS { 0 } else { 1 });
    }

    let policy = Policy::new("/bin/bash") 
        .arg("-c")
        .arg("cargo test")
        .cwd("/path/to/project")
        .network(Network::Deny)
        .read_write("/path/to/project")
        .read_execute("/usr")
        .read("/etc/ld.so.cache");

    let status = Jail::new(policy).spawn().unwrap().wait().unwrap();

    println!("{status}");
}
```

For async applications, build the command and convert it:

```rust
let command = Jail::new(policy).command()?;
let child = tokio::process::Command::from(command)
    .kill_on_drop(true)
    .spawn()?;
```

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

- The namespace backend does not create a PID namespace, so a sandboxed process
  sees the host's `/proc`, can still signal other processes owned by the same
  user, and the sandbox cannot mount a fresh procfs. The filesystem and network
  are isolated, but processes are not. Run sandboxed commands in an environment
  where that matters.

- macOS `sandbox_init` is deprecated by Apple but remains functional.

- Landlock cannot restrict UDP or DNS, so network denial also uses seccomp.
