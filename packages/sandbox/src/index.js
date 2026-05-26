import { spawn } from "node:child_process";
import { buildFlags } from "./flags.js";

export { buildFlags };

export class Sandbox {
  constructor(options = {}, bin = "freezebox") {
    this.options = Object.freeze({ ...options });
    this.bin = bin;
    this.flags = buildFlags(this.options);
  }

  static create(options = {}) {
    return new Sandbox(options, options.bin ?? "freezebox");
  }

  exec(cmd, args = []) {
    return new ShellCommand(this.bin, this.flags, cmd, args);
  }

  sh(strings, ...values) {
    const command = strings.reduce(
      (acc, str, index) => acc + str + (index < values.length ? String(values[index]) : ""),
      "",
    );
    return this.exec("sh", ["-c", command]);
  }

  js(strings, ...values) {
    const code = strings.reduce(
      (acc, str, index) => acc + str + (index < values.length ? String(values[index]) : ""),
      "",
    );
    return this.exec("node", ["-e", code]);
  }
}

export class ShellCommand {
  constructor(bin, flags, cmd, args) {
    this.bin = bin;
    this.flags = flags;
    this.cmd = cmd;
    this.args = args;
  }

  output() {
    return new Promise((resolve) => {
      const child = spawn(this.bin, ["run", ...this.flags, "--", this.cmd, ...this.args], {
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
      const stdout = [];
      const stderr = [];
      child.stdout.on("data", (chunk) => stdout.push(Buffer.from(chunk)));
      child.stderr.on("data", (chunk) => stderr.push(Buffer.from(chunk)));
      child.on("error", (error) => {
        resolve({
          code: null,
          stdout: "",
          stderr: error.message,
          blocked: true,
          reasonCode: "process_launch_failed",
          reason: `freezebox binary could not be launched: ${error.message}`,
        });
      });
      child.on("close", (code) => {
        const stdoutText = Buffer.concat(stdout).toString("utf8");
        try {
          const parsed = JSON.parse(stdoutText);
          resolve(parsed);
        } catch {
          resolve({
            code,
            stdout: stdoutText,
            stderr: Buffer.concat(stderr).toString("utf8"),
            blocked: code !== 0,
          });
        }
      });
    });
  }

  async text() {
    const out = await this.output();
    if (out.blocked || (out.exitCode ?? out.code ?? 0) !== 0) {
      throw new Error(out.reason || out.stderr || "freezebox command failed");
    }
    return out.stdout;
  }

  async json() {
    return JSON.parse(await this.text());
  }
}
