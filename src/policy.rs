use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

mod access;
mod rule;
mod backend;
pub mod limits;
mod network;

#[cfg(test)]
mod test;
pub use self::{access::Access, rule::Rule, backend::Backend, limits::Limits, network::Network};

/// Full description of the sandbox and of the command to execute.
///
/// This is serialized to a private temporary file and read by the helper
/// process. Commands are executed by the helper *after* the policy is applied,
/// so the parent process never runs untrusted code itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// The backend used by the `Jail`
    pub backend: Backend,

    /// The path to the program to spawn / run
    pub program: PathBuf,

    /// The arguments of the program to spawn / run
    pub args: Vec<String>,

    /// The working directory
    pub cwd: Option<PathBuf>,

    /// The env variables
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
            //
            // So, by default, `clear_env` is true.
            clear_env: true,
            rules: Vec::new(),
            network: Network::Deny,
            limits: Limits::default(),
        }
    }

    /// Push an arg to the given [`Policy`]
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }
    
    /// Push many args to the given [`Policy`]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Set the `working directory` of the [`Policy`]
    pub fn cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// Insert an env variable in the [`Policy`]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Insert many env variables in the [`Policy`]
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

    /// Set `clear_env`
    pub fn clear_env(mut self, clear: bool) -> Self {
        self.clear_env = clear;
        self
    }

    /// Set the [backend](`backend::Backend`) of the given [`Policy`]
    pub fn backend(mut self, backend: Backend) -> Self {
        self.backend = backend;
        self
    }

    /// Set the [network](`network::Network`) of the given [`Policy`]
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Set the [limits](`limits::Limits`) of the given [`Policy`]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Push a rule (path & [access](`access::Access`)) to the given [`Policy`]
    pub fn rule(mut self, path: impl Into<PathBuf>, access: Access) -> Self {
        self.rules.push(Rule::new(path, access));
        self
    }

    /// Push a rule for a path, with `read` access.
    pub fn read(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::READ)
    }

    /// Push a rule for a path, with `write` access.
    pub fn write(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::WRITE)
    }

    /// Push a rule for a path, with `execute` access.
    pub fn execute(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::EXECUTE)
    }

    /// Push a rule for a path, with `read` & `write` access.
    pub fn read_write(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::READ_WRITE)
    }

    /// Push a rule for a path, with `read` & `execute` access.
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


