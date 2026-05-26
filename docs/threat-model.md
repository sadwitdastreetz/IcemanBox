# Threat Model

## Assets

- User workspace files.
- Credentials in environment variables or config files.
- Network access to internal or external services.
- Agent runtime metadata and audit logs.

## Untrusted Inputs

- Agent-generated shell commands.
- Agent-generated scripts.
- Tool arguments.
- Files downloaded or produced by agent workflows.

## Primary Threats

- Reading files outside allowed roots.
- Writing or deleting files outside allowed roots.
- Modifying repository metadata such as `.git`.
- Exfiltrating credentials through outbound network calls.
- Leaking real secrets into child process environment variables.
- Leaving runaway child processes after timeout.

## Required Mitigations

- Dedicated low-privilege Windows users for filesystem read isolation.
- ACL refresh per command.
- Protected metadata deny-write rules.
- WFP network blocking for offline sandbox identities.
- Loopback proxy for domain allow-listing and secret substitution.
- Job Object process tree cleanup.
- Fail-closed behavior for missing setup or unsupported platforms.
