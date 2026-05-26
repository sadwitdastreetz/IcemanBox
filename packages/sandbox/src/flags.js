export function buildFlags(options = {}) {
  const flags = [];
  flags.push("--profile", options.profile ?? "workspace-write");

  addList(flags, "--allow-read", options.allowRead);
  addList(flags, "--deny-read", options.denyRead);
  addList(flags, "--allow-write", options.allowWrite);
  addList(flags, "--deny-write", options.denyWrite);

  if (options.allowNet === true) {
    flags.push("--allow-net");
  } else if (Array.isArray(options.allowNet) && options.allowNet.length > 0) {
    flags.push(`--allow-net=${options.allowNet.join(",")}`);
  }
  addList(flags, "--deny-net", options.denyNet);

  if (options.allowEnv === true) {
    flags.push("--allow-env");
  } else if (Array.isArray(options.allowEnv) && options.allowEnv.length > 0) {
    flags.push(`--allow-env=${options.allowEnv.join(",")}`);
  }
  addList(flags, "--deny-env", options.denyEnv);

  if (options.env) {
    for (const [key, value] of Object.entries(options.env)) {
      flags.push("--env", `${key}=${value}`);
    }
  }

  if (options.secrets) {
    for (const [key, config] of Object.entries(options.secrets)) {
      flags.push("--secret", `${key}=${config.value}`);
      if (config.hosts?.length) {
        flags.push("--secret-host", `${key}=${config.hosts.join(",")}`);
      }
    }
  }

  if (options.timeoutMs !== undefined) {
    flags.push("--timeout-ms", String(options.timeoutMs));
  }
  if (options.maxOutputBytes !== undefined) {
    flags.push("--max-output-bytes", String(options.maxOutputBytes));
  }
  if (options.cwd) {
    flags.push("--cwd", options.cwd);
  }

  return flags;
}

function addList(flags, name, values) {
  if (values?.length) {
    flags.push(`${name}=${values.join(",")}`);
  }
}
