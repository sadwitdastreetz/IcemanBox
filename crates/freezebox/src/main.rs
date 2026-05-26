use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use freezebox_core::{PolicyBuildOptions, build_policy, run_policy};
use freezebox_protocol::{ProfileName, SecretSpec};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "freezebox")]
#[command(about = "Windows-first agent sandbox runtime")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Run(RunArgs),
    Setup(JsonFlag),
    Status(JsonFlag),
    Doctor(JsonFlag),
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    Validate { file: PathBuf },
}

#[derive(Debug, Args)]
struct JsonFlag {
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[arg(long = "allow-read", value_delimiter = ',')]
    allow_read: Vec<PathBuf>,
    #[arg(long = "deny-read", value_delimiter = ',')]
    deny_read: Vec<PathBuf>,
    #[arg(long = "allow-write", value_delimiter = ',')]
    allow_write: Vec<PathBuf>,
    #[arg(long = "deny-write", value_delimiter = ',')]
    deny_write: Vec<PathBuf>,
    #[arg(long = "allow-net", num_args = 0..=1, default_missing_value = "", value_delimiter = ',')]
    allow_net: Option<Vec<String>>,
    #[arg(long = "deny-net", value_delimiter = ',')]
    deny_net: Vec<String>,
    #[arg(long = "env")]
    env: Vec<String>,
    #[arg(long = "allow-env", num_args = 0..=1, default_missing_value = "", value_delimiter = ',')]
    allow_env: Option<Vec<String>>,
    #[arg(long = "deny-env", value_delimiter = ',')]
    deny_env: Vec<String>,
    #[arg(long = "secret")]
    secret: Vec<String>,
    #[arg(long = "secret-host")]
    secret_host: Vec<String>,
    #[arg(long = "timeout-ms")]
    timeout_ms: Option<u64>,
    #[arg(long = "max-output-bytes")]
    max_output_bytes: Option<usize>,
    #[arg(long = "cwd")]
    cwd: Option<PathBuf>,
    #[arg(long = "profile", default_value = "workspace-write")]
    profile: ProfileNameArg,
    #[arg(long)]
    json: bool,
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Debug, Clone)]
enum ProfileNameArg {
    Readonly,
    WorkspaceWrite,
    NetworkedWorkspace,
    Unsandboxed,
}

impl std::str::FromStr for ProfileNameArg {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "readonly" => Ok(Self::Readonly),
            "workspace-write" => Ok(Self::WorkspaceWrite),
            "networked-workspace" => Ok(Self::NetworkedWorkspace),
            "unsandboxed" => Ok(Self::Unsandboxed),
            other => Err(format!("unknown profile: {other}")),
        }
    }
}

impl From<ProfileNameArg> for ProfileName {
    fn from(value: ProfileNameArg) -> Self {
        match value {
            ProfileNameArg::Readonly => Self::Readonly,
            ProfileNameArg::WorkspaceWrite => Self::WorkspaceWrite,
            ProfileNameArg::NetworkedWorkspace => Self::NetworkedWorkspace,
            ProfileNameArg::Unsandboxed => Self::Unsandboxed,
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run(args),
        Command::Setup(flag) => print_status(freezebox_windows::setup(), flag.json),
        Command::Status(flag) => print_status(freezebox_windows::status(), flag.json),
        Command::Doctor(flag) => print_status(freezebox_windows::doctor(), flag.json),
        Command::Policy {
            command: PolicyCommand::Validate { file },
        } => validate_policy(file),
    }
}

fn run(args: RunArgs) -> Result<()> {
    let cwd = args
        .cwd
        .unwrap_or(std::env::current_dir().context("resolve current directory")?);
    let policy = build_policy(PolicyBuildOptions {
        profile: args.profile.into(),
        cwd,
        argv: args.command,
        stdin: None,
        allow_net: args.allow_net.map(|domains| {
            domains
                .into_iter()
                .filter(|domain| !domain.trim().is_empty())
                .collect()
        }),
        deny_net: args.deny_net,
        env_set: parse_key_values(args.env, "--env")?,
        allow_env: args.allow_env,
        deny_env: args.deny_env,
        secrets: parse_secrets(args.secret, args.secret_host)?,
        timeout_ms: args.timeout_ms,
        max_output_bytes: args.max_output_bytes,
        pty: false,
    });
    let result = run_policy(&policy);
    let json = serde_json::to_string_pretty(&result)?;
    println!("{json}");
    Ok(())
}

fn validate_policy(file: PathBuf) -> Result<()> {
    let contents = std::fs::read_to_string(&file)
        .with_context(|| format!("read policy file {}", file.display()))?;
    let policy: freezebox_protocol::SandboxPolicy =
        serde_json::from_str(&contents).context("parse policy JSON")?;
    policy.validate().context("validate policy")?;
    println!("policy ok");
    Ok(())
}

fn print_status(status: freezebox_windows::WindowsStatus, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else if status.configured {
        println!("Freezebox sandbox is configured.");
    } else {
        println!(
            "{}",
            status
                .reason
                .unwrap_or_else(|| "Freezebox sandbox is not configured.".to_string())
        );
    }
    Ok(())
}

fn parse_key_values(values: Vec<String>, flag: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for value in values {
        let (key, val) = value
            .split_once('=')
            .with_context(|| format!("{flag} expects KEY=VALUE"))?;
        if key.trim().is_empty() {
            anyhow::bail!("{flag} key must not be empty");
        }
        out.insert(key.to_string(), val.to_string());
    }
    Ok(out)
}

fn parse_secrets(values: Vec<String>, host_values: Vec<String>) -> Result<Vec<SecretSpec>> {
    let mut secrets = parse_key_values(values, "--secret")?
        .into_iter()
        .map(|(key, value)| {
            (
                key.clone(),
                SecretSpec {
                    key,
                    value,
                    hosts: Vec::new(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();

    for host_value in host_values {
        let (key, hosts) = host_value
            .split_once('=')
            .context("--secret-host expects KEY=host1,host2")?;
        let secret = secrets
            .get_mut(key)
            .with_context(|| format!("--secret-host references unknown secret: {key}"))?;
        secret.hosts = hosts
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_string)
            .collect();
    }

    Ok(secrets.into_values().collect())
}
