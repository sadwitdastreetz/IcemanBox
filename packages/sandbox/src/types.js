/**
 * @typedef {"readonly" | "workspace-write" | "networked-workspace" | "unsandboxed"} Profile
 *
 * @typedef {Object} SecretConfig
 * @property {string} value
 * @property {string[]} hosts
 *
 * @typedef {Object} SandboxOptions
 * @property {Profile=} profile
 * @property {string[]=} allowRead
 * @property {string[]=} denyRead
 * @property {string[]=} allowWrite
 * @property {string[]=} denyWrite
 * @property {boolean | string[]=} allowNet
 * @property {string[]=} denyNet
 * @property {string=} cwd
 * @property {number=} timeoutMs
 * @property {number=} maxOutputBytes
 * @property {Record<string,string>=} env
 * @property {boolean | string[]=} allowEnv
 * @property {string[]=} denyEnv
 * @property {Record<string, SecretConfig>=} secrets
 */

export {};
