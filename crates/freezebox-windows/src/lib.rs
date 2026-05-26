use freezebox_protocol::{CommandResult, ReasonCode, SandboxPolicy};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsStatus {
    pub ok: bool,
    pub configured: bool,
    pub elevated_required: bool,
    pub setup_version: u32,
    pub offline_user: String,
    pub online_user: String,
    pub reason: Option<String>,
}

pub const SETUP_VERSION: u32 = 1;
pub const OFFLINE_USER: &str = "FreezeboxSandboxOffline";
pub const ONLINE_USER: &str = "FreezeboxSandboxOnline";

pub fn status() -> WindowsStatus {
    WindowsStatus {
        ok: cfg!(target_os = "windows"),
        configured: false,
        elevated_required: true,
        setup_version: SETUP_VERSION,
        offline_user: OFFLINE_USER.to_string(),
        online_user: ONLINE_USER.to_string(),
        reason: Some(
            "Windows elevated sandbox setup is not implemented in this scaffold yet.".to_string(),
        ),
    }
}

pub fn setup() -> WindowsStatus {
    status()
}

pub fn doctor() -> WindowsStatus {
    status()
}

pub fn run(_policy: &SandboxPolicy) -> CommandResult {
    CommandResult::blocked(
        ReasonCode::SetupRequired,
        "Freezebox Windows elevated sandbox backend is not initialized. Run `freezebox setup` after the backend is implemented.",
    )
}
