from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from typing import Any


def build_flags(options: dict[str, Any] | None = None) -> list[str]:
    options = options or {}
    flags: list[str] = ["--profile", options.get("profile", "workspace-write")]

    def add_list(name: str, key: str) -> None:
        values = options.get(key)
        if values:
            flags.append(f"{name}={','.join(values)}")

    add_list("--allow-read", "allow_read")
    add_list("--deny-read", "deny_read")
    add_list("--allow-write", "allow_write")
    add_list("--deny-write", "deny_write")

    allow_net = options.get("allow_net")
    if allow_net is True:
        flags.append("--allow-net")
    elif isinstance(allow_net, list) and allow_net:
        flags.append(f"--allow-net={','.join(allow_net)}")
    add_list("--deny-net", "deny_net")

    allow_env = options.get("allow_env")
    if allow_env is True:
        flags.append("--allow-env")
    elif isinstance(allow_env, list) and allow_env:
        flags.append(f"--allow-env={','.join(allow_env)}")
    add_list("--deny-env", "deny_env")

    for key, value in (options.get("env") or {}).items():
        flags.extend(["--env", f"{key}={value}"])

    for key, config in (options.get("secrets") or {}).items():
        flags.extend(["--secret", f"{key}={config['value']}"])
        hosts = config.get("hosts") or []
        if hosts:
            flags.extend(["--secret-host", f"{key}={','.join(hosts)}"])

    if "timeout_ms" in options:
        flags.extend(["--timeout-ms", str(options["timeout_ms"])])
    if "max_output_bytes" in options:
        flags.extend(["--max-output-bytes", str(options["max_output_bytes"])])
    if "cwd" in options:
        flags.extend(["--cwd", str(options["cwd"])])

    return flags


@dataclass(frozen=True)
class Sandbox:
    options: dict[str, Any] = field(default_factory=dict)
    bin: str = "freezebox"

    @classmethod
    def create(cls, options: dict[str, Any] | None = None) -> "Sandbox":
        options = dict(options or {})
        bin_path = options.pop("bin", "freezebox")
        return cls(options=options, bin=bin_path)

    def exec(self, cmd: str, args: list[str] | None = None) -> "ShellCommand":
        return ShellCommand(self.bin, build_flags(self.options), cmd, list(args or []))

    def sh(self, command: str) -> "ShellCommand":
        return self.exec("sh", ["-c", command])

    def py(self, code: str) -> "ShellCommand":
        return self.exec("python", ["-c", code])


@dataclass(frozen=True)
class ShellCommand:
    bin: str
    flags: list[str]
    cmd: str
    args: list[str]

    def output(self) -> dict[str, Any]:
        argv = [self.bin, "run", *self.flags, "--", self.cmd, *self.args]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        except FileNotFoundError as exc:
            return {
                "exitCode": None,
                "stdout": "",
                "stderr": str(exc),
                "blocked": True,
                "reasonCode": "process_launch_failed",
                "reason": f"freezebox binary could not be launched: {exc}",
            }

        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {
                "exitCode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "blocked": proc.returncode != 0,
            }

    def text(self) -> str:
        out = self.output()
        if out.get("blocked") or (out.get("exitCode") not in (0, None)):
            raise RuntimeError(out.get("reason") or out.get("stderr") or "freezebox command failed")
        return str(out.get("stdout", ""))

    def json(self) -> Any:
        return json.loads(self.text())
