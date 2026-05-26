use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use thiserror::Error;

pub const PROTECTED_METADATA_NAMES: &[&str] = &[".git", ".codex", ".agents", ".freezebox"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileSystemAccess {
    Read,
    Write,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SandboxPath {
    Path { path: PathBuf },
    Special { value: SpecialPath },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpecialPath {
    Workspace,
    Temp,
    Home,
    Root,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileSystemEntry {
    pub path: SandboxPath,
    pub access: FileSystemAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum NetworkPolicy {
    Deny,
    AllowAll,
    AllowDomains {
        #[serde(default)]
        allow: Vec<String>,
        #[serde(default)]
        deny: Vec<String>,
    },
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self::Deny
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EnvPolicy {
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub set: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretSpec {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessPolicy {
    pub cwd: PathBuf,
    pub argv: Vec<String>,
    #[serde(default)]
    pub stdin: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default)]
    pub pty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxPolicy {
    pub profile: ProfileName,
    #[serde(default)]
    pub file_system: Vec<FileSystemEntry>,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub env: EnvPolicy,
    #[serde(default)]
    pub secrets: Vec<SecretSpec>,
    pub process: ProcessPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileName {
    Readonly,
    WorkspaceWrite,
    NetworkedWorkspace,
    Unsandboxed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ReasonCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    SandboxNotInitialized,
    SetupRequired,
    PolicyInvalid,
    PathOutsideSandbox,
    NetworkDenied,
    SecretHostDenied,
    ProcessLaunchFailed,
    Timeout,
    InternalError,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("process argv must not be empty")]
    EmptyArgv,
    #[error("secret key must not be empty")]
    EmptySecretKey,
    #[error("duplicate secret key: {0}")]
    DuplicateSecretKey(String),
    #[error("domain must not be empty")]
    EmptyDomain,
}

pub fn default_timeout_ms() -> u64 {
    20_000
}

pub fn default_max_output_bytes() -> usize {
    64 * 1024
}

impl CommandResult {
    pub fn blocked(code: ReasonCode, reason: impl Into<String>) -> Self {
        Self {
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
            blocked: true,
            reason_code: Some(code),
            reason: Some(reason.into()),
            audit_id: None,
        }
    }
}

impl SandboxPolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.process.argv.is_empty() {
            return Err(PolicyError::EmptyArgv);
        }

        let mut keys = std::collections::BTreeSet::new();
        for secret in &self.secrets {
            if secret.key.trim().is_empty() {
                return Err(PolicyError::EmptySecretKey);
            }
            if !keys.insert(secret.key.clone()) {
                return Err(PolicyError::DuplicateSecretKey(secret.key.clone()));
            }
            for host in &secret.hosts {
                if host.trim().is_empty() {
                    return Err(PolicyError::EmptyDomain);
                }
            }
        }

        if let NetworkPolicy::AllowDomains { allow, deny } = &self.network {
            for domain in allow.iter().chain(deny.iter()) {
                if domain.trim().is_empty() {
                    return Err(PolicyError::EmptyDomain);
                }
            }
        }
        Ok(())
    }
}

pub fn profile_policy(profile: ProfileName, cwd: PathBuf, argv: Vec<String>) -> SandboxPolicy {
    let process = ProcessPolicy {
        cwd,
        argv,
        stdin: None,
        timeout_ms: default_timeout_ms(),
        max_output_bytes: default_max_output_bytes(),
        pty: false,
    };

    match profile {
        ProfileName::Readonly => SandboxPolicy {
            profile: ProfileName::Readonly,
            file_system: vec![FileSystemEntry {
                path: SandboxPath::Special {
                    value: SpecialPath::Workspace,
                },
                access: FileSystemAccess::Read,
            }],
            network: NetworkPolicy::Deny,
            env: EnvPolicy::default(),
            secrets: Vec::new(),
            process,
        },
        ProfileName::WorkspaceWrite | ProfileName::NetworkedWorkspace => SandboxPolicy {
            network: if matches!(profile, ProfileName::NetworkedWorkspace) {
                NetworkPolicy::AllowDomains {
                    allow: Vec::new(),
                    deny: Vec::new(),
                }
            } else {
                NetworkPolicy::Deny
            },
            profile,
            file_system: vec![
                FileSystemEntry {
                    path: SandboxPath::Special {
                        value: SpecialPath::Workspace,
                    },
                    access: FileSystemAccess::Write,
                },
                FileSystemEntry {
                    path: SandboxPath::Special {
                        value: SpecialPath::Temp,
                    },
                    access: FileSystemAccess::Write,
                },
            ],
            env: EnvPolicy::default(),
            secrets: Vec::new(),
            process,
        },
        ProfileName::Unsandboxed => SandboxPolicy {
            profile: ProfileName::Unsandboxed,
            file_system: vec![FileSystemEntry {
                path: SandboxPath::Special {
                    value: SpecialPath::Root,
                },
                access: FileSystemAccess::Write,
            }],
            network: NetworkPolicy::AllowAll,
            env: EnvPolicy::default(),
            secrets: Vec::new(),
            process,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_write_profile_denies_network_by_default() {
        let policy = profile_policy(
            ProfileName::WorkspaceWrite,
            PathBuf::from("C:/work"),
            vec!["cmd.exe".to_string()],
        );
        assert_eq!(policy.network, NetworkPolicy::Deny);
    }

    #[test]
    fn validation_rejects_duplicate_secrets() {
        let mut policy = profile_policy(
            ProfileName::Readonly,
            PathBuf::from("C:/work"),
            vec!["cmd.exe".to_string()],
        );
        policy.secrets = vec![
            SecretSpec {
                key: "TOKEN".to_string(),
                value: "a".to_string(),
                hosts: Vec::new(),
            },
            SecretSpec {
                key: "TOKEN".to_string(),
                value: "b".to_string(),
                hosts: Vec::new(),
            },
        ];
        assert_eq!(
            policy.validate(),
            Err(PolicyError::DuplicateSecretKey("TOKEN".to_string()))
        );
    }
}
