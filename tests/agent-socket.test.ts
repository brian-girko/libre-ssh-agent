import test from 'node:test';
import assert from 'node:assert/strict';
import {
  agentEnvCommand,
  generateAgentSocketPath,
  MAX_AGENT_SOCKET_PATH_BYTES,
  normalizeAgentSocketPath,
} from '../src/shared/agent-socket';

test('SSH agent socket paths normalize and reject unsafe values', () => {
  assert.deepEqual(normalizeAgentSocketPath('  /tmp/agent.sock  '), {
    ok: true,
    value: '/tmp/agent.sock',
  });
  assert.equal(normalizeAgentSocketPath('').ok, false);
  assert.equal(normalizeAgentSocketPath('relative.sock').ok, false);
  assert.equal(normalizeAgentSocketPath('/').ok, false);
  assert.equal(normalizeAgentSocketPath('/tmp/').ok, false);
  assert.equal(normalizeAgentSocketPath('/tmp//agent.sock').ok, false);
  assert.equal(normalizeAgentSocketPath('/tmp/../agent.sock').ok, false);
  assert.equal(normalizeAgentSocketPath('/tmp/a\nb.sock').ok, false);
  assert.equal(normalizeAgentSocketPath(`/${'x'.repeat(MAX_AGENT_SOCKET_PATH_BYTES)}`).ok, false);
});

test('generated SSH agent socket paths are unique and shell-safe', () => {
  const first = generateAgentSocketPath();
  const second = generateAgentSocketPath();
  assert.match(first, /^\/tmp\/libre-ssh-agent-[0-9a-f]{24}\/agent\.sock$/);
  assert.notEqual(first, second);
  assert.deepEqual(normalizeAgentSocketPath(first), { ok: true, value: first });
  assert.equal(agentEnvCommand('/tmp/a b.sock'), "export SSH_AUTH_SOCK='/tmp/a b.sock'");
  assert.equal(agentEnvCommand("/tmp/it's.sock"), "export SSH_AUTH_SOCK='/tmp/it'\\''s.sock'");
});
