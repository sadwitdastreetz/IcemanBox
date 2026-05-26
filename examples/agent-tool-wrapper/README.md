# Agent Tool Wrapper Example

This example shows the intended integration shape for agents.

```ts
import { Sandbox } from "@freezebox/sandbox";

const sandbox = Sandbox.create({
  profile: "workspace-write",
  allowNet: ["api.openai.com"],
  secrets: {
    OPENAI_API_KEY: {
      value: process.env.OPENAI_API_KEY ?? "",
      hosts: ["api.openai.com"],
    },
  },
});

const result = await sandbox.exec("node", ["tool.js"]).output();
```

Until the Windows elevated backend is implemented, sandboxed commands return a
blocked result instead of running unsandboxed.
