// Per-profile SSH agent socket path. The path is local to each browser profile
// and is intentionally kept out of encrypted backups so restoring a backup on
// another profile cannot cause two agents to bind the same socket.

import { randomBytes, toHex, utf8Encode } from './bytes';

export const SSH_AGENT_SOCKET_PATH_STORAGE_KEY = 'sshAgentSocketPath';
// Keep below the smallest Unix domain socket path limit (104 bytes on macOS).
export const MAX_AGENT_SOCKET_PATH_BYTES = 100;

export type AgentSocketPathResult =
  | { ok: true; value: string }
  | { ok: false; message: string };

export function normalizeAgentSocketPath(value: unknown): AgentSocketPathResult {
  if (typeof value !== 'string') {
    return { ok: false, message: 'Enter an absolute path for the SSH agent socket.' };
  }
  const path = value.trim();
  if (!path) {
    return { ok: false, message: 'Enter an absolute path for the SSH agent socket.' };
  }
  if (/[\u0000-\u001f\u007f]/.test(path)) {
    return { ok: false, message: 'The socket path cannot contain control characters.' };
  }
  if (!path.startsWith('/')) {
    return { ok: false, message: 'The socket path must be an absolute path starting with /.' };
  }
  if (path === '/' || path.endsWith('/')) {
    return { ok: false, message: 'Enter a socket file path, not a directory.' };
  }
  if (utf8Encode(path).length > MAX_AGENT_SOCKET_PATH_BYTES) {
    return {
      ok: false,
      message: `The socket path must be at most ${MAX_AGENT_SOCKET_PATH_BYTES} bytes.`,
    };
  }
  const segments = path.slice(1).split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return { ok: false, message: 'The socket path must not contain empty, . or .. segments.' };
  }
  return { ok: true, value: path };
}

export function generateAgentSocketPath(): string {
  return `/tmp/libre-ssh-agent-${toHex(randomBytes(12))}/agent.sock`;
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function agentEnvCommand(socketPath: string): string {
  return `export SSH_AUTH_SOCK=${shellSingleQuote(socketPath)}`;
}
