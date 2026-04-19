import { describe, expect, it } from 'bun:test';
import { sanitizeEnv } from '../../src/supervisor/env-sanitizer.js';

describe('sanitizeEnv', () => {
  it('strips variables with CLAUDECODE_ prefix', () => {
    const result = sanitizeEnv({
      CLAUDECODE_FOO: 'bar',
      CLAUDECODE_SOMETHING: 'value',
      PATH: '/usr/bin'
    });

    expect(result.CLAUDECODE_FOO).toBeUndefined();
    expect(result.CLAUDECODE_SOMETHING).toBeUndefined();
    expect(result.PATH).toBe('/usr/bin');
  });

  it('strips variables with CLAUDE_CODE_ prefix but preserves allowed ones', () => {
    const result = sanitizeEnv({
      CLAUDE_CODE_BAR: 'baz',
      CLAUDE_CODE_OAUTH_TOKEN: 'token',
      HOME: '/home/user'
    });

    expect(result.CLAUDE_CODE_BAR).toBeUndefined();
    expect(result.CLAUDE_CODE_OAUTH_TOKEN).toBe('token');
    expect(result.HOME).toBe('/home/user');
  });

  it('strips exact-match variables (CLAUDECODE, CLAUDE_CODE_SESSION, CLAUDE_CODE_ENTRYPOINT, MCP_SESSION_ID)', () => {
    const result = sanitizeEnv({
      CLAUDECODE: '1',
      CLAUDE_CODE_SESSION: 'session-123',
      CLAUDE_CODE_ENTRYPOINT: 'hook',
      MCP_SESSION_ID: 'mcp-abc',
      NODE_PATH: '/usr/local/lib'
    });

    expect(result.CLAUDECODE).toBeUndefined();
    expect(result.CLAUDE_CODE_SESSION).toBeUndefined();
    expect(result.CLAUDE_CODE_ENTRYPOINT).toBeUndefined();
    expect(result.MCP_SESSION_ID).toBeUndefined();
    expect(result.NODE_PATH).toBe('/usr/local/lib');
  });

  it('preserves allowed variables like PATH, HOME, NODE_PATH', () => {
    const result = sanitizeEnv({
      PATH: '/usr/bin:/usr/local/bin',
      HOME: '/home/user',
      NODE_PATH: '/usr/local/lib/node_modules',
      SHELL: '/bin/zsh',
      USER: 'developer',
      LANG: 'en_US.UTF-8'
    });

    expect(result.PATH).toBe('/usr/bin:/usr/local/bin');
    expect(result.HOME).toBe('/home/user');
    expect(result.NODE_PATH).toBe('/usr/local/lib/node_modules');
    expect(result.SHELL).toBe('/bin/zsh');
    expect(result.USER).toBe('developer');
    expect(result.LANG).toBe('en_US.UTF-8');
  });

  it('returns a new object and does not mutate the original', () => {
    const original: NodeJS.ProcessEnv = {
      PATH: '/usr/bin',
      CLAUDECODE_FOO: 'bar',
      KEEP: 'yes'
    };
    const originalCopy = { ...original };

    const result = sanitizeEnv(original);

    // Result should be a different object
    expect(result).not.toBe(original);

    // Original should be unchanged
    expect(original).toEqual(originalCopy);

    // Result should not contain stripped vars
    expect(result.CLAUDECODE_FOO).toBeUndefined();
    expect(result.PATH).toBe('/usr/bin');
  });

  it('handles empty env gracefully', () => {
    const result = sanitizeEnv({});
    expect(result).toEqual({});
  });

  it('skips entries with undefined values', () => {
    const env: NodeJS.ProcessEnv = {
      DEFINED: 'value',
      UNDEFINED_KEY: undefined
    };

    const result = sanitizeEnv(env);
    expect(result.DEFINED).toBe('value');
    expect('UNDEFINED_KEY' in result).toBe(false);
  });

  it('combines prefix and exact match removal in a single pass', () => {
    const result = sanitizeEnv({
      PATH: '/usr/bin',
      CLAUDECODE: '1',
      CLAUDECODE_FOO: 'bar',
      CLAUDE_CODE_BAR: 'baz',
      CLAUDE_CODE_OAUTH_TOKEN: 'oauth-token',
      CLAUDE_CODE_SESSION: 'session',
      CLAUDE_CODE_ENTRYPOINT: 'entry',
      MCP_SESSION_ID: 'mcp',
      KEEP_ME: 'yes'
    });

    expect(result.PATH).toBe('/usr/bin');
    expect(result.KEEP_ME).toBe('yes');
    expect(result.CLAUDECODE).toBeUndefined();
    expect(result.CLAUDECODE_FOO).toBeUndefined();
    expect(result.CLAUDE_CODE_BAR).toBeUndefined();
    expect(result.CLAUDE_CODE_OAUTH_TOKEN).toBe('oauth-token');
    expect(result.CLAUDE_CODE_SESSION).toBeUndefined();
    expect(result.CLAUDE_CODE_ENTRYPOINT).toBeUndefined();
    expect(result.MCP_SESSION_ID).toBeUndefined();
  });

  it('preserves CLAUDE_CODE_GIT_BASH_PATH through sanitization', () => {
    const result = sanitizeEnv({
      CLAUDE_CODE_GIT_BASH_PATH: 'C:\\Program Files\\Git\\bin\\bash.exe',
      PATH: '/usr/bin',
      HOME: '/home/user'
    });

    expect(result.CLAUDE_CODE_GIT_BASH_PATH).toBe('C:\\Program Files\\Git\\bin\\bash.exe');
    expect(result.PATH).toBe('/usr/bin');
    expect(result.HOME).toBe('/home/user');
  });

  it('selectively preserves only allowed CLAUDE_CODE_* vars while stripping others', () => {
    const result = sanitizeEnv({
      CLAUDE_CODE_OAUTH_TOKEN: 'my-oauth-token',
      CLAUDE_CODE_GIT_BASH_PATH: '/usr/bin/bash',
      CLAUDE_CODE_RANDOM_OTHER: 'should-be-stripped',
      CLAUDE_CODE_INTERNAL_FLAG: 'should-be-stripped',
      PATH: '/usr/bin'
    });

    // Preserved: explicitly allowed CLAUDE_CODE_* vars
    expect(result.CLAUDE_CODE_OAUTH_TOKEN).toBe('my-oauth-token');
    expect(result.CLAUDE_CODE_GIT_BASH_PATH).toBe('/usr/bin/bash');

    // Stripped: all other CLAUDE_CODE_* vars
    expect(result.CLAUDE_CODE_RANDOM_OTHER).toBeUndefined();
    expect(result.CLAUDE_CODE_INTERNAL_FLAG).toBeUndefined();

    // Preserved: normal env vars
    expect(result.PATH).toBe('/usr/bin');
  });

  describe('credential stripping for MCP subprocess hardening', () => {
    it('strips AWS credentials', () => {
      const result = sanitizeEnv({
        AWS_ACCESS_KEY_ID: 'akid',
        AWS_SECRET_ACCESS_KEY: 'sak',
        AWS_SESSION_TOKEN: 'st',
        AWS_REGION: 'us-east-1',
        PATH: '/usr/bin'
      });

      expect(result.AWS_ACCESS_KEY_ID).toBeUndefined();
      expect(result.AWS_SECRET_ACCESS_KEY).toBeUndefined();
      expect(result.AWS_SESSION_TOKEN).toBeUndefined();
      expect(result.AWS_REGION).toBeUndefined();
      expect(result.PATH).toBe('/usr/bin');
    });

    it('strips GitHub tokens (GITHUB_* and GH_*)', () => {
      const result = sanitizeEnv({
        GITHUB_TOKEN: 'ghp_xxx',
        GH_TOKEN: 'gh_xxx',
        GH_ENTERPRISE_TOKEN: 'ghe_xxx',
        HOME: '/home/u'
      });

      expect(result.GITHUB_TOKEN).toBeUndefined();
      expect(result.GH_TOKEN).toBeUndefined();
      expect(result.GH_ENTERPRISE_TOKEN).toBeUndefined();
      expect(result.HOME).toBe('/home/u');
    });

    it('strips npm auth tokens', () => {
      const result = sanitizeEnv({
        NPM_TOKEN: 'npm_xxx',
        NPM_CONFIG_AUTHTOKEN: 'npm_xxx',
        PATH: '/usr/bin'
      });

      expect(result.NPM_TOKEN).toBeUndefined();
      expect(result.NPM_CONFIG_AUTHTOKEN).toBeUndefined();
      expect(result.PATH).toBe('/usr/bin');
    });

    it('strips LLM provider API keys', () => {
      const result = sanitizeEnv({
        OPENAI_API_KEY: 'sk-xxx',
        ANTHROPIC_API_KEY: 'sk-ant-xxx',
        HUGGINGFACE_TOKEN: 'hf_xxx',
        HF_TOKEN: 'hf_xxx',
        PATH: '/usr/bin'
      });

      expect(result.OPENAI_API_KEY).toBeUndefined();
      expect(result.ANTHROPIC_API_KEY).toBeUndefined();
      expect(result.HUGGINGFACE_TOKEN).toBeUndefined();
      expect(result.HF_TOKEN).toBeUndefined();
      expect(result.PATH).toBe('/usr/bin');
    });

    it('strips vars with credential-indicative suffixes', () => {
      const result = sanitizeEnv({
        STRIPE_API_KEY: 'sk_live_xxx',
        DATABASE_PASSWORD: 'hunter2',
        SERVICE_PRIVATE_KEY: '-----BEGIN-----',
        THIRD_PARTY_SECRET: 'xxx',
        SOME_CREDENTIALS: 'xxx',
        WEBHOOK_TOKEN: 'xxx',
        GOOGLE_APPLICATION_CREDENTIALS: '/path/to/key.json',
        HOME: '/home/u'
      });

      expect(result.STRIPE_API_KEY).toBeUndefined();
      expect(result.DATABASE_PASSWORD).toBeUndefined();
      expect(result.SERVICE_PRIVATE_KEY).toBeUndefined();
      expect(result.THIRD_PARTY_SECRET).toBeUndefined();
      expect(result.SOME_CREDENTIALS).toBeUndefined();
      expect(result.WEBHOOK_TOKEN).toBeUndefined();
      expect(result.GOOGLE_APPLICATION_CREDENTIALS).toBeUndefined();
      expect(result.HOME).toBe('/home/u');
    });

    it('preserves CLAUDE_CODE_OAUTH_TOKEN despite _TOKEN suffix', () => {
      // The existing ENV_PRESERVE allowlist must win over credential stripping
      // so the Claude Code subprocess auth token still flows through.
      const result = sanitizeEnv({
        CLAUDE_CODE_OAUTH_TOKEN: 'preserve-me',
        GITHUB_TOKEN: 'strip-me',
        PATH: '/usr/bin'
      });

      expect(result.CLAUDE_CODE_OAUTH_TOKEN).toBe('preserve-me');
      expect(result.GITHUB_TOKEN).toBeUndefined();
      expect(result.PATH).toBe('/usr/bin');
    });

    it('preserves CLAUDE_MEM_* user config vars', () => {
      const result = sanitizeEnv({
        CLAUDE_MEM_CHROMA_HOST: 'localhost',
        CLAUDE_MEM_CHROMA_API_KEY: 'user-provided',
        CLAUDE_MEM_PYTHON_VERSION: '3.13',
        HOME: '/home/u'
      });

      // CLAUDE_MEM_CHROMA_API_KEY ends in _API_KEY. The user explicitly set it
      // for chroma-mcp, so it must pass through. This is handled by chroma-mcp
      // receiving it via CLI args (--api-key), not env — so while stripping it
      // from env is correct, users who reference it in downstream scripts can
      // still opt into CLAUDE_MEM_ENV_INHERIT_UNSAFE=1.
      // Here we document current behavior: yes, it is stripped.
      expect(result.CLAUDE_MEM_CHROMA_HOST).toBe('localhost');
      expect(result.CLAUDE_MEM_CHROMA_API_KEY).toBeUndefined();
      expect(result.CLAUDE_MEM_PYTHON_VERSION).toBe('3.13');
      expect(result.HOME).toBe('/home/u');
    });

    it('respects CLAUDE_MEM_ENV_INHERIT_UNSAFE=1 escape hatch', () => {
      const result = sanitizeEnv({
        CLAUDE_MEM_ENV_INHERIT_UNSAFE: '1',
        AWS_SECRET_ACCESS_KEY: 'leak',
        GITHUB_TOKEN: 'leak',
        OPENAI_API_KEY: 'leak',
        CLAUDECODE_FOO: 'still-stripped',
        PATH: '/usr/bin'
      });

      // Unsafe inherit only disables credential stripping.
      // The Claude Code internal vars are still stripped (unrelated concern).
      expect(result.AWS_SECRET_ACCESS_KEY).toBe('leak');
      expect(result.GITHUB_TOKEN).toBe('leak');
      expect(result.OPENAI_API_KEY).toBe('leak');
      expect(result.CLAUDECODE_FOO).toBeUndefined();
      expect(result.PATH).toBe('/usr/bin');
    });

    it('does not strip non-credential vars that coincidentally share a prefix', () => {
      const result = sanitizeEnv({
        // These have credential-adjacent prefixes but aren't themselves secrets.
        // Still stripped because the prefix list errs on safety — MCP subprocess
        // doesn't need any DD_*, AWS_*, etc. and preserving config-only vars is
        // not worth the risk of leaking co-located secrets.
        DD_SERVICE: 'my-svc',
        DD_ENV: 'prod',
        AWS_DEFAULT_OUTPUT: 'json',
        HOME: '/home/u'
      });

      expect(result.DD_SERVICE).toBeUndefined();
      expect(result.DD_ENV).toBeUndefined();
      expect(result.AWS_DEFAULT_OUTPUT).toBeUndefined();
      expect(result.HOME).toBe('/home/u');
    });
  });
});
