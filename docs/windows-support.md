# Windows Support Matrix

| Capability | Status | Notes |
| --- | --- | --- |
| CLI policy parsing | Scaffolded | Implemented in Rust CLI/core. |
| Structured blocked results | Scaffolded | Used until backend is ready. |
| Dedicated sandbox users | Planned | Requires elevated setup. |
| DPAPI credential storage | Planned | Store under `%ProgramData%\\Freezebox\\Sandbox`. |
| ACL read/write roots | Planned | Per-command refresh. |
| Restricted token narrowing | Planned | Defense-in-depth, not sole boundary. |
| Job Object timeout cleanup | Planned | Required before v1 security claim. |
| WFP direct network block | Planned | Offline identity only talks to proxy. |
| Secret proxy | Scaffolded | Policy helpers exist; proxy server pending. |
| TypeScript SDK | Scaffolded | Flag generation and subprocess wrapper. |
| Python SDK | Scaffolded | Flag generation and subprocess wrapper. |
