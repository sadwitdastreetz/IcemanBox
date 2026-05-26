# Freezebox

Freezebox is a Windows-first sandbox runtime for agent and tool execution.

The project is intentionally fail-closed while the Windows elevated backend is
being implemented. The public CLI, policy model, TypeScript SDK, Python SDK, and
documentation are scaffolded so the OS-level backend can be developed behind a
stable interface.

## Goals

- Run agent-generated commands with filesystem, network, and secret controls.
- Use a Windows elevated setup with dedicated low-privilege users for real read
  isolation.
- Expose a small CLI plus TypeScript and Python SDKs.
- Keep non-Windows support limited to protocol and SDK validation for v1.

## CLI

```powershell
freezebox run --profile workspace-write -- echo hello
freezebox status --json
freezebox setup --json
freezebox policy validate policy.json
```

Sandboxed execution currently returns a structured blocked result until the
Windows elevated backend is implemented. Explicit `--profile unsandboxed` is a
debug escape hatch and is not a sandbox.

## Security Status

Freezebox is not ready to protect customer data yet. See
[docs/security-model.md](docs/security-model.md) and
[docs/threat-model.md](docs/threat-model.md).
