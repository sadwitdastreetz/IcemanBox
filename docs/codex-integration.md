# Codex-Style Integration Notes

Codex permission profiles map naturally to Freezebox policies:

- read-only profile -> `readonly`
- workspace-write profile -> `workspace-write`
- additional writable roots -> `--allow-write`
- network grant -> `--allow-net`
- denied reads/writes -> `--deny-read` / `--deny-write`

Approval flows should widen a single command policy and never mutate the
default session policy without user confirmation.
