// End-to-end native-client test without Chrome:
// stock native-client host.js -> its script VM running native/agent-server.js
// -> SSH agent client. This is the exact transport and agent the extension uses.
//
// There is no helper binary and no child process: the script sent to the stock
// host owns the socket and speaks the agent protocol in-process.

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import net from 'node:net';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const hostScript = join(root, 'third_party/native-client/host.js');
const skipWithoutNativeClient = existsSync(hostScript)
  ? false
  : 'third_party/native-client not present; run "npm run fetch-native-client"';
const agentScript = readFileSync(join(root, 'native/agent-server.js'), 'utf8');
const fixturePub = readFileSync(join(here, 'fixtures/id_ed25519_plain.pub'), 'utf8').trim().split(/\s+/);
const keyBlobB64 = fixturePub[1];
const keyBlob = Buffer.from(keyBlobB64, 'base64');
const PERMISSIONS = ['net', 'fs', 'path', 'buffer', 'process', 'crypto', 'timers'];
const AGENT_SOURCE = 'ssh-agent';

function sleep(ms: number): Promise<void> {
  return new Promise((resolveSleep) => setTimeout(resolveSleep, ms));
}

function nativeFrame(value: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(value), 'utf8');
  const length = Buffer.alloc(4);
  length.writeUInt32LE(body.length, 0);
  return Buffer.concat([length, body]);
}

function agentFrame(payload: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(payload.length, 0);
  return Buffer.concat([length, payload]);
}

function sshString(value: Buffer | string): Buffer {
  const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value;
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([length, bytes]);
}

function fakeSignatureBlob(): Buffer {
  return Buffer.concat([sshString('ssh-ed25519'), sshString(Buffer.alloc(64, 0x5a))]);
}

class HostHarness {
  child: ChildProcessWithoutNullStreams;
  private readBuffer = Buffer.alloc(0);
  private messages: any[] = [];
  private waiters: Array<{ predicate: (msg: any) => boolean; resolve: (msg: any) => void }> = [];
  private stderr = '';

  constructor(env: NodeJS.ProcessEnv) {
    this.child = spawn(process.execPath, [hostScript], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    this.child.stdout.on('data', (chunk: Buffer) => this.onData(chunk));
    this.child.stderr.on('data', (chunk: Buffer) => {
      this.stderr += chunk.toString();
    });
  }

  private onData(chunk: Buffer): void {
    this.readBuffer = Buffer.concat([this.readBuffer, chunk]);
    while (this.readBuffer.length >= 4) {
      const length = this.readBuffer.readUInt32LE(0);
      if (this.readBuffer.length < 4 + length) break;
      const body = this.readBuffer.subarray(4, 4 + length);
      this.readBuffer = this.readBuffer.subarray(4 + length);
      let message: any;
      try {
        message = JSON.parse(body.toString('utf8'));
      } catch {
        continue;
      }
      this.dispatch(message);
    }
  }

  private dispatch(message: any): void {
    const index = this.waiters.findIndex((waiter) => waiter.predicate(message));
    if (index >= 0) {
      const [waiter] = this.waiters.splice(index, 1);
      waiter.resolve(message);
    } else {
      this.messages.push(message);
    }
  }

  send(message: unknown): void {
    this.child.stdin.write(nativeFrame(message));
  }

  waitFor(predicate: (msg: any) => boolean, timeoutMs = 6000, label = 'native host message'): Promise<any> {
    const index = this.messages.findIndex(predicate);
    if (index >= 0) {
      const [message] = this.messages.splice(index, 1);
      return Promise.resolve(message);
    }
    return new Promise((resolveWait, rejectWait) => {
      const timer = setTimeout(() => {
        const waiterIndex = this.waiters.indexOf(waiter);
        if (waiterIndex >= 0) this.waiters.splice(waiterIndex, 1);
        rejectWait(new Error(`Timed out waiting for ${label}. stderr: ${this.stderr.slice(0, 1000)}`));
      }, timeoutMs);
      const waiter = {
        predicate,
        resolve: (message: any) => {
          clearTimeout(timer);
          resolveWait(message);
        },
      };
      this.waiters.push(waiter);
    });
  }

  async stop(): Promise<void> {
    for (const waiter of this.waiters.splice(0)) waiter.resolve(null);
    if (this.child.exitCode !== null || this.child.signalCode !== null) return;
    const exited = new Promise<void>((resolveExit) => this.child.once('exit', () => resolveExit()));
    this.child.stdin.end();
    await Promise.race([exited, sleep(3000)]);
    if (this.child.exitCode === null && this.child.signalCode === null) this.child.kill('SIGKILL');
  }
}

class AgentClient {
  socket: net.Socket;
  private readBuffer = Buffer.alloc(0);
  private responses: Buffer[] = [];
  private waiters: Array<(payload: Buffer) => void> = [];
  private closed = false;

  private constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on('data', (chunk: Buffer) => this.onData(chunk));
    socket.on('close', () => {
      this.closed = true;
    });
  }

  static connect(path: string): Promise<AgentClient> {
    return new Promise((resolveConnect, rejectConnect) => {
      const socket = net.connect({ path }, () => resolveConnect(new AgentClient(socket)));
      socket.once('error', rejectConnect);
    });
  }

  private onData(chunk: Buffer): void {
    this.readBuffer = Buffer.concat([this.readBuffer, chunk]);
    while (this.readBuffer.length >= 4) {
      const length = this.readBuffer.readUInt32BE(0);
      if (this.readBuffer.length < 4 + length) break;
      const payload = this.readBuffer.subarray(4, 4 + length);
      this.readBuffer = this.readBuffer.subarray(4 + length);
      const waiter = this.waiters.shift();
      if (waiter) waiter(payload);
      else this.responses.push(payload);
    }
  }

  request(payload: Buffer, timeoutMs = 4000): Promise<Buffer> {
    this.socket.write(agentFrame(payload));
    if (this.responses.length > 0) return Promise.resolve(this.responses.shift()!);
    return new Promise((resolveResponse, rejectResponse) => {
      const timer = setTimeout(() => rejectResponse(new Error('Timed out waiting for agent response')), timeoutMs);
      this.waiters.push((response) => {
        clearTimeout(timer);
        resolveResponse(response);
      });
    });
  }

  send(payload: Buffer): void {
    this.socket.write(agentFrame(payload));
  }

  destroy(): void {
    if (!this.closed) this.socket.destroy();
  }
}

function signRequestBody(blob: Buffer, data: Buffer, flags: number): Buffer {
  const flagsBytes = Buffer.alloc(4);
  flagsBytes.writeUInt32BE(flags, 0);
  return Buffer.concat([Buffer.from([13]), sshString(blob), sshString(data), flagsBytes]);
}

function parseIdentitiesAnswer(answer: Buffer): Array<{ blob: Buffer; comment: string }> {
  assert.equal(answer[0], 12, 'expected SSH_AGENT_IDENTITIES_ANSWER');
  let offset = 1;
  const count = answer.readUInt32BE(offset);
  offset += 4;
  const keys: Array<{ blob: Buffer; comment: string }> = [];
  for (let i = 0; i < count; i++) {
    const blobLength = answer.readUInt32BE(offset);
    offset += 4;
    const blob = answer.subarray(offset, offset + blobLength);
    offset += blobLength;
    const commentLength = answer.readUInt32BE(offset);
    offset += 4;
    const comment = answer.subarray(offset, offset + commentLength).toString('utf8');
    offset += commentLength;
    keys.push({ blob, comment });
  }
  assert.equal(offset, answer.length, 'no trailing bytes in identities answer');
  return keys;
}

interface ResponderOptions {
  identities?: Array<{ blob: string; comment: string }> | null;
  autoSign?: boolean;
  signature?: Buffer;
}

function startResponder(host: HostHarness, uuid: string, options: ResponderOptions = {}) {
  const state = {
    signRequests: [] as any[],
    listRequests: [] as any[],
    cancelled: [] as any[],
    autoSign: options.autoSign ?? true,
    identities: options.identities === undefined
      ? [{ blob: keyBlobB64, comment: 'fixture key' }]
      : options.identities,
    signature: options.signature ?? fakeSignatureBlob(),
  };
  const post = (data: unknown): void => {
    host.send({ cmd: 'post-message', uuid, data });
  };
  const pump = async (): Promise<void> => {
    for (;;) {
      const event = await host.waitFor(
        (msg) => msg?.source === AGENT_SOURCE && msg.type !== 'ready' && msg.type !== 'log',
        8_000,
        'native agent event',
      ).catch(() => null);
      if (!event) return;
      if (event.type === 'fatal') {
        throw new Error(`Native agent failed: ${event.error}`);
      }
      if (event.type === 'list-request') {
        state.listRequests.push(event);
        if (state.identities) {
          post({ type: 'identities', id: event.id, keys: state.identities });
        }
        continue;
      }
      if (event.type === 'sign-request') {
        state.signRequests.push(event);
        if (state.autoSign) {
          post({
            type: 'sign-response',
            id: event.id,
            ok: true,
            signature: state.signature.toString('base64'),
            algorithm: 'ssh-ed25519',
          });
        }
        continue;
      }
      if (event.type === 'cancelled') state.cancelled.push(event);
    }
  };
  void pump();
  return state;
}

async function startHost(home: string, socketPath: string): Promise<HostHarness> {
  const host = new HostHarness({ ...process.env, HOME: home });
  const uuid = '11111111111111111111111111111111';
  host.send({
    cmd: 'script',
    uuid,
    permissions: PERMISSIONS,
    args: [socketPath],
    script: agentScript,
  });
  return host;
}

async function waitForReady(host: HostHarness): Promise<string> {
  for (;;) {
    const event = await host.waitFor(
      (msg) => msg?.source === AGENT_SOURCE && (msg.type === 'ready' || msg.type === 'fatal'),
      8_000,
      'agent ready',
    );
    if (event.type === 'fatal') throw new Error(`Native agent failed to start: ${event.error}`);
    if (event.type === 'ready') return event.socketPath;
  }
}

test('native-client script owns an SSH agent: list, sign, refusal, cancellation, ssh-add', { timeout: 30_000, skip: skipWithoutNativeClient }, async () => {
  if (!existsSync(hostScript)) assert.fail('Missing vendored stock native-client host.js');
  const home = mkdtempSync(join(tmpdir(), 'libre-ssh-agent-test-'));
  const expectedSocket = join(home, 'agent.sock');
  let host: HostHarness | null = null;
  let client1: AgentClient | null = null;
  let client2: AgentClient | null = null;
  try {
    host = await startHost(home, expectedSocket);
    const socketPath = await waitForReady(host);
    assert.equal(socketPath, expectedSocket);

    const responder = startResponder(host, '11111111111111111111111111111111', { autoSign: true });

    // 1. Identity listing.
    client1 = await AgentClient.connect(socketPath);
    const identities = parseIdentitiesAnswer(await client1.request(Buffer.from([11])));
    assert.equal(identities.length, 1);
    assert.deepEqual(identities[0].blob, keyBlob);
    assert.equal(identities[0].comment, 'fixture key');

    // 2. Signing through native-client's script VM.
    const challenge = Buffer.from('end-to-end challenge');
    const signed = await client1.request(signRequestBody(keyBlob, challenge, 0));
    assert.equal(signed[0], 14, 'expected SSH_AGENT_SIGN_RESPONSE');
    const sigLength = signed.readUInt32BE(1);
    assert.equal(sigLength, responder.signature.length);
    assert.deepEqual(signed.subarray(5, 5 + sigLength), responder.signature);

    const firstSign = responder.signRequests.find((request) => request.data === challenge.toString('base64'));
    if (!firstSign) throw new Error('native agent did not forward the sign request to the extension');
    assert.equal(firstSign.flags, 0);
    assert.ok(firstSign.expiresAt > Date.now());
    assert.equal(firstSign.source, AGENT_SOURCE);

    // 3. Key management is not exposed over the agent socket.
    const refused = await client1.request(Buffer.from([17, 0, 0, 0, 0]));
    assert.deepEqual(refused, Buffer.from([5]));

    // 4. Disconnecting while a prompt is pending cancels it.
    responder.autoSign = false;
    client2 = await AgentClient.connect(socketPath);
    const cancelChallenge = Buffer.from('client goes away');
    client2.send(signRequestBody(keyBlob, cancelChallenge, 0));
    let cancelSign: any = null;
    const deadline = Date.now() + 3000;
    while (!cancelSign && Date.now() < deadline) {
      cancelSign = responder.signRequests.find((request) => request.data === cancelChallenge.toString('base64'));
      if (!cancelSign) await sleep(20);
    }
    if (!cancelSign) throw new Error('native agent did not receive the cancellation test sign request');
    client2.destroy();
    client2 = null;
    let cancelled = responder.cancelled.find((message) => message.id === cancelSign.id);
    const cancelDeadline = Date.now() + 3000;
    while (!cancelled && Date.now() < cancelDeadline) {
      await sleep(20);
      cancelled = responder.cancelled.find((message) => message.id === cancelSign.id);
    }
    assert.ok(cancelled, 'closing the SSH client should cancel the pending prompt');
    assert.equal(cancelled.reason, 'client-disconnected');
    responder.autoSign = true;

    // 5. Real OpenSSH client lists the identity. Must be asynchronous so this
    // process can keep playing the extension side while ssh-add is running.
    const sshAdd = await new Promise<{ code: number | null; stdout: string; stderr: string; missing: boolean }>((resolveRun) => {
      const child = spawn('ssh-add', ['-l'], {
        env: { ...process.env, SSH_AUTH_SOCK: socketPath },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      let settled = false;
      const finish = (result: { code: number | null; stdout: string; stderr: string; missing: boolean }): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolveRun(result);
      };
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        finish({ code: null, stdout, stderr: `${stderr} (timed out)`, missing: false });
      }, 6000);
      child.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString(); });
      child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });
      child.on('error', (error: NodeJS.ErrnoException) => {
        finish({ code: null, stdout, stderr: error.message, missing: error.code === 'ENOENT' });
      });
      child.on('exit', (code) => finish({ code, stdout, stderr, missing: false }));
    });
    if (!sshAdd.missing) {
      assert.equal(sshAdd.code, 0, `ssh-add -l failed: ${sshAdd.stderr}`);
      const expectedFingerprint = 'SHA256:' + createHash('sha256').update(keyBlob).digest('base64').replace(/=+$/, '');
      assert.ok(
        sshAdd.stdout.includes(`256 ${expectedFingerprint} fixture key (ED25519)`),
        `unexpected ssh-add output: ${sshAdd.stdout}`,
      );
    }
  } finally {
    client2?.destroy();
    client1?.destroy();
    if (host) await host.stop();
    assert.equal(existsSync(expectedSocket), false, 'native host exit should remove the agent socket');
    rmSync(home, { recursive: true, force: true });
  }
});

test('native agent forwards session-bind and only signs with connection-selected keys', { timeout: 30_000, skip: skipWithoutNativeClient }, async () => {
  const home = mkdtempSync(join(tmpdir(), 'libre-ssh-agent-bind-'));
  let host: HostHarness | null = null;
  const clients: AgentClient[] = [];
  try {
    host = await startHost(home, join(home, 'agent.sock'));
    const socketPath = await waitForReady(host);
    const responder = startResponder(host, '11111111111111111111111111111111', { autoSign: true });

    const hostBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(Buffer.alloc(32, 9))]);
    const sessionId = Buffer.alloc(32, 4);
    const kexSig = Buffer.concat([sshString('ssh-ed25519'), sshString(Buffer.alloc(64, 7))]);
    const bind = Buffer.concat([
      Buffer.from([27]),
      sshString('session-bind@openssh.com'),
      sshString(hostBlob),
      sshString(sessionId),
      sshString(kexSig),
      Buffer.from([0]),
    ]);

    const client = await AgentClient.connect(socketPath);
    clients.push(client);
    assert.deepEqual(await client.request(bind), Buffer.from([6]));

    // query advertises the one extension the agent implements
    const query = Buffer.concat([Buffer.from([27]), sshString('query')]);
    const queryAnswer = await client.request(query);
    assert.equal(queryAnswer[0], 29);
    assert.ok(queryAnswer.includes(Buffer.from('session-bind@openssh.com')));
    // unknown extensions are refused
    assert.deepEqual(
      await client.request(Buffer.concat([Buffer.from([27]), sshString('nope@example.com')])),
      Buffer.from([5]),
    );

    // Listing forwards the binding and a connection id to the extension.
    const identities = parseIdentitiesAnswer(await client.request(Buffer.from([11])));
    assert.equal(identities.length, 1);
    const listRequest = responder.listRequests[0];
    assert.equal(
      listRequest.host.hostFingerprint,
      'SHA256:' + createHash('sha256').update(hostBlob).digest('base64').replace(/=+$/, ''),
    );
    assert.equal(listRequest.host.hostKeyType, 'ssh-ed25519');
    assert.equal(listRequest.host.sessionId, sessionId.toString('base64'));
    assert.equal(listRequest.host.kexSignature, kexSig.toString('base64'));
    assert.equal(listRequest.host.isForwarding, false);
    assert.match(listRequest.connectionId, /^[a-f0-9]{16}$/);

    // A second list on the same socket reuses the remembered selection.
    const secondList = parseIdentitiesAnswer(await client.request(Buffer.from([11])));
    assert.equal(secondList.length, 1);
    await sleep(50);
    assert.equal(responder.listRequests.length, 1);

    // Signing with a key this connection never advertised is refused at the
    // socket without bothering the extension.
    const otherBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(Buffer.alloc(32, 1))]);
    const signsBefore = responder.signRequests.length;
    assert.deepEqual(await client.request(signRequestBody(otherBlob, Buffer.from('bad'), 0)), Buffer.from([5]));
    await sleep(50);
    assert.equal(responder.signRequests.length, signsBefore);

    // Signing with the selected key is forwarded with the same binding.
    const signed = await client.request(signRequestBody(keyBlob, Buffer.from('good'), 0));
    assert.equal(signed[0], 14);
    const signRequest = responder.signRequests[responder.signRequests.length - 1];
    assert.equal(signRequest.connectionId, listRequest.connectionId);
    assert.equal(signRequest.host.hostFingerprint, listRequest.host.hostFingerprint);
    assert.equal(signRequest.keyBlob, keyBlobB64);
  } finally {
    for (const client of clients) client.destroy();
    if (host) await host.stop();
    rmSync(home, { recursive: true, force: true });
  }
});

test('a new native-client host replaces a stale socket left by a killed host', { timeout: 30_000, skip: skipWithoutNativeClient }, async () => {
  const home = mkdtempSync(join(tmpdir(), 'libre-ssh-agent-stale-'));
  const expectedSocket = join(home, 'agent.sock');
  let host1: HostHarness | null = null;
  let host2: HostHarness | null = null;
  try {
    host1 = await startHost(home, expectedSocket);
    const firstSocket = await waitForReady(host1);
    assert.equal(firstSocket, expectedSocket);
    // SIGKILL skips Node's exit handler, leaving the socket file behind.
    host1.child.kill('SIGKILL');
    await new Promise<void>((resolveExit) => host1!.child.once('exit', () => resolveExit()));
    assert.equal(existsSync(expectedSocket), true, 'SIGKILL should leave a stale socket path');

    host2 = await startHost(home, expectedSocket);
    const secondSocket = await waitForReady(host2);
    assert.equal(secondSocket, expectedSocket);
    startResponder(host2, '11111111111111111111111111111111', { identities: [] });
    const client = await AgentClient.connect(secondSocket);
    try {
      const answer = await client.request(Buffer.from([11]));
      assert.deepEqual(answer, Buffer.from([12, 0, 0, 0, 0]));
    } finally {
      client.destroy();
    }
  } finally {
    await host1?.stop();
    await host2?.stop();
    assert.equal(existsSync(expectedSocket), false);
    rmSync(home, { recursive: true, force: true });
  }
});

test('native agents on different socket paths run side by side and reject invalid paths', { timeout: 30_000, skip: skipWithoutNativeClient }, async () => {
  const home = mkdtempSync(join(tmpdir(), 'libre-ssh-agent-paths-'));
  const socketA = join(home, 'profile-a.sock');
  const socketB = join(home, 'profile-b.sock');
  let hostA: HostHarness | null = null;
  let hostB: HostHarness | null = null;
  try {
    hostA = await startHost(home, socketA);
    hostB = await startHost(home, socketB);
    assert.equal(await waitForReady(hostA), socketA);
    assert.equal(await waitForReady(hostB), socketB);
    assert.ok(existsSync(socketA));
    assert.ok(existsSync(socketB));

    const invalid = await startHost(home, 'relative/agent.sock');
    try {
      const event = await invalid.waitFor(
        (msg) => msg?.source === AGENT_SOURCE && msg.type === 'fatal',
        8_000,
        'invalid socket path fatal',
      );
      assert.match(event.error, /valid absolute file path/);
    } finally {
      await invalid.stop();
    }
  } finally {
    await hostA?.stop();
    await hostB?.stop();
    assert.equal(existsSync(socketA), false);
    assert.equal(existsSync(socketB), false);
    rmSync(home, { recursive: true, force: true });
  }
});
