import test from "node:test";
import assert from "node:assert/strict";
import { buildFlags, Sandbox } from "../src/index.js";

test("buildFlags maps sandbox options to CLI flags", () => {
  assert.deepEqual(
    buildFlags({
      profile: "networked-workspace",
      allowNet: ["api.openai.com"],
      denyWrite: [".git"],
      secrets: {
        OPENAI_API_KEY: {
          value: "sk-test",
          hosts: ["api.openai.com"],
        },
      },
    }),
    [
      "--profile",
      "networked-workspace",
      "--deny-write=.git",
      "--allow-net=api.openai.com",
      "--secret",
      "OPENAI_API_KEY=sk-test",
      "--secret-host",
      "OPENAI_API_KEY=api.openai.com",
    ],
  );
});

test("missing binary returns blocked result", async () => {
  const sandbox = new Sandbox({ profile: "workspace-write" }, "definitely-missing-freezebox");
  const out = await sandbox.exec("echo", ["hi"]).output();
  assert.equal(out.blocked, true);
  assert.equal(out.reasonCode, "process_launch_failed");
});
