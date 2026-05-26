import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from freezebox import Sandbox, build_flags


def test_build_flags_maps_options() -> None:
    assert build_flags(
        {
            "profile": "networked-workspace",
            "allow_net": ["api.openai.com"],
            "deny_write": [".git"],
            "secrets": {
                "OPENAI_API_KEY": {
                    "value": "sk-test",
                    "hosts": ["api.openai.com"],
                }
            },
        }
    ) == [
        "--profile",
        "networked-workspace",
        "--deny-write=.git",
        "--allow-net=api.openai.com",
        "--secret",
        "OPENAI_API_KEY=sk-test",
        "--secret-host",
        "OPENAI_API_KEY=api.openai.com",
    ]


def test_missing_binary_returns_blocked_result() -> None:
    sandbox = Sandbox({}, "definitely-missing-freezebox")
    out = sandbox.exec("echo", ["hi"]).output()
    assert out["blocked"] is True
    assert out["reasonCode"] == "process_launch_failed"
