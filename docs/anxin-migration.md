# Anxin Migration Notes

Replace the anxin-specific native runner contract with the Freezebox CLI/SDK.

## Mapping

- `ANXIN_WINDOWS_SANDBOX_RUNNER` becomes `freezebox` binary discovery.
- anxin `workspace-write` maps to Freezebox `workspace-write`.
- anxin audit log fields map to Freezebox `auditId` and future audit log files.
- Command guards should become UX hints only. The security boundary must live in
  Freezebox's Windows backend.

## Compatibility Adapter

An adapter can translate anxin's JSON stdin request into:

```powershell
freezebox run --profile workspace-write --cwd <workingDirectory> -- <argv...>
```

The adapter must propagate `blocked`, `reasonCode`, and `reason` exactly.
