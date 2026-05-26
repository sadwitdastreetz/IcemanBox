use freezebox_network_proxy::SecretStore;
use freezebox_protocol::{
    CommandResult, EnvPolicy, NetworkPolicy, ProfileName, ReasonCode, SandboxPolicy, SecretSpec,
    default_max_output_bytes, default_timeout_ms, profile_policy,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct PolicyBuildOptions {
    pub profile: ProfileName,
    pub cwd: PathBuf,
    pub argv: Vec<String>,
    pub stdin: Option<String>,
    pub allow_net: Option<Vec<String>>,
    pub deny_net: Vec<String>,
    pub env_set: BTreeMap<String, String>,
    pub allow_env: Option<Vec<String>>,
    pub deny_env: Vec<String>,
    pub secrets: Vec<SecretSpec>,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: Option<usize>,
    pub pty: bool,
}

pub fn build_policy(options: PolicyBuildOptions) -> SandboxPolicy {
    let mut policy = profile_policy(options.profile, options.cwd, options.argv);
    policy.process.stdin = options.stdin;
    policy.process.timeout_ms = options.timeout_ms.unwrap_or_else(default_timeout_ms);
    policy.process.max_output_bytes = options
        .max_output_bytes
        .unwrap_or_else(default_max_output_bytes);
    policy.process.pty = options.pty;
    policy.env = EnvPolicy {
        allow: options.allow_env,
        deny: options.deny_env,
        set: options.env_set,
    };
    policy.secrets = options.secrets;

    if let Some(allow) = options.allow_net {
        policy.network = if allow.is_empty() {
            NetworkPolicy::AllowAll
        } else {
            NetworkPolicy::AllowDomains {
                allow,
                deny: options.deny_net,
            }
        };
    } else if !options.deny_net.is_empty() {
        policy.network = NetworkPolicy::AllowDomains {
            allow: Vec::new(),
            deny: options.deny_net,
        };
    }

    policy
}

pub fn run_policy(policy: &SandboxPolicy) -> CommandResult {
    if let Err(err) = policy.validate() {
        return CommandResult::blocked(ReasonCode::PolicyInvalid, err.to_string());
    }

    let _secret_store = SecretStore::new(&policy.secrets);

    if matches!(policy.profile, ProfileName::Unsandboxed) {
        return run_unsandboxed(policy);
    }

    if cfg!(target_os = "windows") {
        freezebox_windows::run(policy)
    } else {
        CommandResult::blocked(
            ReasonCode::SandboxNotInitialized,
            "Freezebox v1 only promises Windows execution; this platform has no active sandbox backend.",
        )
    }
}

fn run_unsandboxed(policy: &SandboxPolicy) -> CommandResult {
    let mut cmd = Command::new(&policy.process.argv[0]);
    cmd.args(&policy.process.argv[1..])
        .current_dir(&policy.process.cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if policy.process.stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }

    let output = match cmd.output() {
        Ok(output) => output,
        Err(err) => {
            return CommandResult::blocked(
                ReasonCode::ProcessLaunchFailed,
                format!("process launch failed: {err}"),
            );
        }
    };
    let stdout_raw = output.stdout;
    let stderr_raw = output.stderr;
    let (stdout, stdout_truncated) = truncate_utf8(stdout_raw, policy.process.max_output_bytes);
    let (stderr, stderr_truncated) = truncate_utf8(stderr_raw, policy.process.max_output_bytes);
    CommandResult {
        exit_code: output.status.code(),
        stdout,
        stderr,
        timed_out: false,
        truncated: stdout_truncated || stderr_truncated,
        blocked: false,
        reason_code: None,
        reason: None,
        audit_id: None,
    }
}

fn truncate_utf8(bytes: Vec<u8>, max: usize) -> (String, bool) {
    let truncated = bytes.len() > max;
    let take = bytes.len().min(max);
    (
        String::from_utf8_lossy(&bytes[..take]).to_string(),
        truncated,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_write_policy_is_fail_closed_on_this_backend() {
        let policy = build_policy(PolicyBuildOptions {
            profile: ProfileName::WorkspaceWrite,
            cwd: std::env::current_dir().unwrap(),
            argv: vec!["echo".to_string(), "hi".to_string()],
            stdin: None,
            allow_net: None,
            deny_net: Vec::new(),
            env_set: BTreeMap::new(),
            allow_env: None,
            deny_env: Vec::new(),
            secrets: Vec::new(),
            timeout_ms: None,
            max_output_bytes: None,
            pty: false,
        });
        let result = run_policy(&policy);
        assert!(result.blocked);
    }

    #[test]
    fn unsandboxed_profile_runs_explicit_debug_commands() {
        let policy = build_policy(PolicyBuildOptions {
            profile: ProfileName::Unsandboxed,
            cwd: std::env::current_dir().unwrap(),
            argv: if cfg!(windows) {
                vec!["cmd".to_string(), "/C".to_string(), "echo ok".to_string()]
            } else {
                vec!["sh".to_string(), "-c".to_string(), "printf ok".to_string()]
            },
            stdin: None,
            allow_net: Some(Vec::new()),
            deny_net: Vec::new(),
            env_set: BTreeMap::new(),
            allow_env: None,
            deny_env: Vec::new(),
            secrets: Vec::new(),
            timeout_ms: None,
            max_output_bytes: Some(64),
            pty: false,
        });
        let result = run_policy(&policy);
        assert!(!result.blocked);
        assert!(result.stdout.contains("ok"));
    }
}
