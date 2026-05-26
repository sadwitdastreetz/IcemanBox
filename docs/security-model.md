# Security Model

Freezebox v1 is Windows-first.

## Intended Boundary

The intended Windows boundary is:

1. An elevated setup prepares dedicated low-privilege users:
   `FreezeboxSandboxOffline` and `FreezeboxSandboxOnline`.
2. Each command refreshes ACLs for the requested read and write roots.
3. The command runner starts under the dedicated user identity.
4. The runner narrows execution further with restricted tokens and capability SIDs.
5. Offline execution is blocked from direct outbound network access by WFP and can
   only use the local proxy.

## Current Scaffold Status

The backend is not implemented yet. Sandboxed commands return a structured
blocked result. This is intentional: Freezebox must never silently fall back to
unsandboxed execution.

`--profile unsandboxed` is an explicit debug mode and is outside the sandbox
security boundary.

## Non-Goals For v1

- macOS/Linux execution isolation.
- Protection from the logged-in OS user or local administrators.
- Kernel exploit resistance.
- Browser or GUI application sandboxing.
