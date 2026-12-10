use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Filesystem rights granted to a sandboxed path.
///
/// Landlock and Seatbelt are allow-list models: rights not listed here are
/// denied. `write` implies `read` because most tools cannot write a file they
/// cannot read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Access {
    pub const NONE: Self = Self {
        read: false,
        write: false,
        execute: false,
    };
    pub const READ: Self = Self {
        read: true,
        write: false,
        execute: false,
    };
    pub const WRITE: Self = Self {
        read: true,
        write: true,
        execute: false,
    };
    pub const EXECUTE: Self = Self {
        read: true,
        write: false,
        execute: true,
    };
    pub const READ_WRITE: Self = Self::WRITE;
    pub const READ_EXECUTE: Self = Self::EXECUTE;
    pub const ALL: Self = Self {
        read: true,
        write: true,
        execute: true,
    };

    pub fn is_empty(self) -> bool {
        !self.read && !self.write && !self.execute
    }

    pub fn union(self, other: Self) -> Self {
        Self {
            read: self.read || other.read,
            write: self.write || other.write,
            execute: self.execute || other.execute,
        }
    }
}

/// A single path rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub path: PathBuf,
    pub access: Access,
}

impl Rule {
    pub fn new(path: impl Into<PathBuf>, access: Access) -> Self {
        Self {
            path: path.into(),
            access,
        }
    }
}

/// Which OS mechanism should confine the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// Pick the best available backend. Never silently runs unsandboxed.
    Auto,
    /// Linux: Landlock + seccomp.
    Landlock,
    /// Linux: user + mount namespaces, plus seccomp.
    Namespace,
    /// macOS: Seatbelt (`sandbox_init`).
    Seatbelt,
    /// Explicitly disable OS confinement. Only for tests and local debugging.
    Trusted,
}

/// Network policy for the sandboxed process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    /// Deny all socket creation for internet families.
    Deny,
    /// Leave networking untouched.
    Allow,
}

/// Resource limits applied with `setrlimit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// `RLIMIT_CORE`. Defaults to 0 to avoid dumping secrets to disk.
    pub core_size: Option<u64>,
    /// `RLIMIT_NOFILE`.
    pub nofile: Option<u64>,
    /// `RLIMIT_FSIZE`, in bytes.
    pub fsize: Option<u64>,
    /// `RLIMIT_CPU`, in seconds.
    pub cpu_seconds: Option<u64>,
    /// `RLIMIT_AS`, in bytes. Disabled by default: some toolchains reserve a
    /// large address space.
    pub address_space: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            core_size: Some(0),
            nofile: Some(4096),
            fsize: Some(1024 * 1024 * 1024),
            cpu_seconds: None,
            address_space: None,
        }
    }
}

/// Full description of the sandbox and of the command to execute.
///
/// This is serialized to a private temporary file and read by the helper
/// process. Commands are executed by the helper *after* the policy is applied,
/// so the parent process never runs untrusted code itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub backend: Backend,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    /// When true the helper starts from an empty environment and only exports
    /// `env`. When false the parent environment is inherited before `env` is
    /// applied.
    pub clear_env: bool,
    pub rules: Vec<Rule>,
    pub network: Network,
    pub limits: Limits,
}

impl Policy {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            backend: Backend::Auto,
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            // A coding agent almost always wants a clean environment: it avoids
            // leaking API keys from the host process.
            clear_env: true,
            rules: Vec::new(),
            network: Network::Deny,
            limits: Limits::default(),
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.env
            .extend(vars.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    pub fn clear_env(mut self, clear: bool) -> Self {
        self.clear_env = clear;
        self
    }

    pub fn backend(mut self, backend: Backend) -> Self {
        self.backend = backend;
        self
    }

    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    pub fn rule(mut self, path: impl Into<PathBuf>, access: Access) -> Self {
        self.rules.push(Rule::new(path, access));
        self
    }

    pub fn read(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::READ)
    }

    pub fn write(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::WRITE)
    }

    pub fn execute(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::EXECUTE)
    }

    pub fn read_write(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::READ_WRITE)
    }

    pub fn read_execute(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::READ_EXECUTE)
    }

    /// Validate constraints which cannot be expressed in the type system.
    pub fn validate(&self) -> crate::JailResult<()> {
        if self.program.as_os_str().is_empty() {
            return Err(crate::JailError::Policy("program must not be empty".into()));
        }

        for rule in &self.rules {
            if rule.path.as_os_str().is_empty() {
                return Err(crate::JailError::Policy(
                    "rule path must not be empty".into(),
                ));
            }
        }

        if let Some(cwd) = &self.cwd {
            if !cwd.is_absolute() {
                return Err(crate::JailError::Policy(format!(
                    "cwd must be absolute: {}",
                    cwd.display()
                )));
            }
        }

        Ok(())
    }
}

/// Convenience helper to check whether `path` is a descendant of `parent`.
///
/// Used by callers which need to decide whether a cwd is writable before
/// launching a tool.
pub fn is_within(parent: &Path, path: &Path) -> bool {
    path.starts_with(parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_accumulates_rules() {
        let policy = Policy::new("/bin/bash")
            .read("/usr")
            .write("/tmp/work")
            .env("HOME", "/tmp/work");
        assert_eq!(policy.rules.len(), 2);
        assert_eq!(policy.env.get("HOME").unwrap(), "/tmp/work");
    }
}
