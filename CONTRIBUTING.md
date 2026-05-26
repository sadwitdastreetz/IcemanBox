# Contributing

Freezebox is security-sensitive. Changes that weaken sandbox behavior must be
explicitly documented and tested.

## Development

```powershell
cargo test
npm --prefix packages/sandbox test
python -m pytest sdks/python/tests
```

## Rules

- Sandboxed execution must fail closed when setup is missing.
- Do not add automatic fallback to unsandboxed execution.
- Keep public JSON result fields stable.
- Add tests for policy precedence and Windows path handling when changing policy
  code.
