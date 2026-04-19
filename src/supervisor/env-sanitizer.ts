export const ENV_PREFIXES = ['CLAUDECODE_', 'CLAUDE_CODE_'];
export const ENV_EXACT_MATCHES = new Set([
  'CLAUDECODE',
  'CLAUDE_CODE_SESSION',
  'CLAUDE_CODE_ENTRYPOINT',
  'MCP_SESSION_ID',
]);

/** Vars that start with CLAUDE_CODE_ but must be preserved for subprocess auth/tooling */
export const ENV_PRESERVE = new Set([
  'CLAUDE_CODE_OAUTH_TOKEN',
  'CLAUDE_CODE_GIT_BASH_PATH',
]);

/**
 * Credential-bearing env var prefixes — stripped before spawning subprocesses
 * like chroma-mcp. The MCP subprocess has no legitimate need for cloud / VCS /
 * package-registry / LLM-provider credentials from the parent shell, and leaking
 * them broadens the blast radius of any compromise in the subprocess's dependency
 * tree (chroma-mcp is fetched at runtime via `uvx` with no version pin in the
 * project manifest).
 *
 * Users who deliberately need a specific secret in the subprocess env can set
 * `CLAUDE_MEM_ENV_INHERIT_UNSAFE=1` to disable this stripping.
 */
export const ENV_SECRET_PREFIXES = [
  'AWS_',
  'AZURE_',
  'GCP_',
  'GOOGLE_APPLICATION_',
  'GH_',
  'GITHUB_',
  'GITLAB_',
  'HF_',
  'HUGGINGFACE_',
  'OPENAI_',
  'ANTHROPIC_',
  'NPM_',
  'SLACK_',
  'STRIPE_',
  'SENTRY_',
  'DD_',
  'DATADOG_',
  'CIRCLE_',
  'BITBUCKET_',
];

/** Credential-indicative suffixes — stripped regardless of prefix. */
export const ENV_SECRET_SUFFIXES = [
  '_TOKEN',
  '_API_KEY',
  '_APIKEY',
  '_SECRET',
  '_SECRET_KEY',
  '_ACCESS_KEY',
  '_PASSWORD',
  '_PRIVATE_KEY',
  '_CREDENTIALS',
  '_CREDENTIAL',
];

function looksLikeCredential(key: string): boolean {
  if (ENV_SECRET_PREFIXES.some(prefix => key.startsWith(prefix))) return true;
  if (ENV_SECRET_SUFFIXES.some(suffix => key.endsWith(suffix))) return true;
  return false;
}

export function sanitizeEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = {};
  const inheritUnsafe = env.CLAUDE_MEM_ENV_INHERIT_UNSAFE === '1';

  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (ENV_PRESERVE.has(key)) { sanitized[key] = value; continue; }
    if (ENV_EXACT_MATCHES.has(key)) continue;
    if (ENV_PREFIXES.some(prefix => key.startsWith(prefix))) continue;
    if (!inheritUnsafe && looksLikeCredential(key)) continue;
    sanitized[key] = value;
  }

  return sanitized;
}
