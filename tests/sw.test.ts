// Service-worker integration test with a minimal in-memory Chrome API mock.
// It exercises the real service worker module (vault RPCs, native transport,
// agent messages, approval queue, confirmation window lifecycle, session grants)
// without a browser. No key or password is printed.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign as signData, verify as verifySignature } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { argon2id } from 'hash-wasm';
import { asBufferSource, concatBytes, fromBase64, randomBytes, toBase64, utf8Encode } from '../src/shared/bytes';
import { APP_PREFERENCES_STORAGE_KEY, KEEPASS_HELPER_EXTENSION_IDS } from '../src/shared/keepass';
import { inspectOpenSshPrivateKey, parseOpenSshPrivateKey } from '../src/shared/openssh';
import { AUTO_LOCK_MS, SELECT_TIMEOUT_MS, TIMED_GRANT_MINUTES } from '../src/shared/protocol';
import { SSH_AGENT_SOCKET_PATH_STORAGE_KEY } from '../src/shared/agent-socket';
import { DESTINATION_KEY_MEMORY_STORAGE_KEY } from '../src/shared/key-picker';

const EXTENSION_ID = 'affjodpbclhhbmhcpdbnocaabjblbkml';
const SOCKET_PATH = '/tmp/libre-ssh-agent-test/agent.sock';
const PASSWORD = 'correct horse battery staple';
const sleep = (ms: number) => new Promise((resolveSleep) => setTimeout(resolveSleep, ms));

// Capture the 15-minute auto-lock timers instead of waiting for them, so the
// test can assert when they are armed, cleared, and fired.
interface MockAutoLockTimer {
  run: () => void;
  cleared: boolean;
}
const autoLockTimers: MockAutoLockTimer[] = [];
// Capture timed-grant timers as well. Grant expiry is also checked lazily, but
// tests need to verify that timers are armed, re-armed, and cancelled.
interface MockGrantTimer extends MockAutoLockTimer {
  delay: number;
}
const grantTimers: MockGrantTimer[] = [];
const realSetTimeout = globalThis.setTimeout;
const realClearTimeout = globalThis.clearTimeout;
(globalThis as any).setTimeout = ((handler: (...args: any[]) => void, delay?: number, ...args: any[]) => {
  const isGrantDelay = typeof handler === 'function' && (
    (TIMED_GRANT_MINUTES as readonly number[]).some((minutes) => delay === minutes * 60_000)
    || grantTimers.some((timer) => timer.delay === delay && !timer.cleared)
  );
  if (typeof handler === 'function' && (delay === AUTO_LOCK_MS || isGrantDelay)) {
    const timer: MockGrantTimer = {
      delay: delay ?? 0,
      run: () => handler(...args),
      cleared: false,
    };
    // A 15-minute timed grant has the same delay as auto-lock. Track the same
    // timer in both lists so either test can observe it without guessing which
    // subsystem scheduled it.
    if (delay === AUTO_LOCK_MS) autoLockTimers.push(timer);
    if (isGrantDelay) grantTimers.push(timer);
    return { __mockAutoLockTimer: timer, __mockGrantTimer: timer };
  }
  return realSetTimeout(handler, delay, ...args);
}) as typeof setTimeout;
(globalThis as any).clearTimeout = ((handle: any) => {
  const timer = handle && handle.__mockAutoLockTimer as MockAutoLockTimer | undefined;
  if (timer) {
    timer.cleared = true;
    return;
  }
  const grantTimer = handle && handle.__mockGrantTimer as MockGrantTimer | undefined;
  if (grantTimer) {
    grantTimer.cleared = true;
    return;
  }
  realClearTimeout(handle);
}) as typeof clearTimeout;

// Grant enforcement uses performance.now(), so advancing this offset simulates
// elapsed time without waiting. Wall-clock Date.now() deliberately stays put.
const realPerformanceNow = performance.now.bind(performance);
let monotonicOffsetMs = 0;
performance.now = () => realPerformanceNow() + monotonicOffsetMs;

function activeGrantTimers(): MockGrantTimer[] {
  return grantTimers.filter((timer) => !timer.cleared);
}

function activeAutoLockTimers(): MockAutoLockTimer[] {
  return autoLockTimers.filter((timer) => !timer.cleared);
}

class MockEvent {
  listeners: Array<(...args: any[]) => any> = [];
  addListener(listener: (...args: any[]) => any): void {
    this.listeners.push(listener);
  }
  removeListener(listener: (...args: any[]) => any): void {
    this.listeners = this.listeners.filter((item) => item !== listener);
  }
  fire(...args: any[]): void {
    for (const listener of [...this.listeners]) listener(...args);
  }
}

class MockPort {
  onMessage = new MockEvent();
  onDisconnect = new MockEvent();
  sent: any[] = [];
  disconnected = false;
  uuid: string | null = null;

  postMessage(message: any): void {
    this.sent.push(message);
    if (message?.cmd === 'script') {
      this.uuid = message.uuid;
      // Emulate native-client's script starting and the agent binding its socket.
      queueMicrotask(() => {
        if (!this.disconnected) {
          this.onMessage.fire({ source: 'ssh-agent', type: 'ready', socketPath: SOCKET_PATH, pid: 4242 });
        }
      });
    }
  }

  disconnect(): void {
    if (this.disconnected) return;
    this.disconnected = true;
    queueMicrotask(() => this.onDisconnect.fire());
  }
}

const storage: Record<string, any> = {};
storage[SSH_AGENT_SOCKET_PATH_STORAGE_KEY] = SOCKET_PATH;
const createdWindows: any[] = [];
const openWindows = new Map<number, any>();
const removedWindows: number[] = [];
let nextWindowId = 100;
const broadcasts: any[] = [];
const alarms = new Map<string, any>();
const notificationsCreated: Array<{ id: string; options: any }> = [];
const createdContextMenus: any[] = [];
let currentPort: MockPort | null = null;

const onMessageEvent = new MockEvent();
const onStartupEvent = new MockEvent();
const onInstalledEvent = new MockEvent();
const onAlarmEvent = new MockEvent();
const onWindowRemovedEvent = new MockEvent();
const onContextMenuClickedEvent = new MockEvent();

const chromeMock: any = {
  runtime: {
    id: EXTENSION_ID,
    lastError: undefined,
    getURL(path = ''): string {
      return `chrome-extension://${EXTENSION_ID}/${path}`;
    },
    async getPlatformInfo() {
      return { os: 'linux', arch: 'x86-64', nacl_arch: 'x86-64' };
    },
    connectNative(name: string): MockPort {
      if (name !== 'com.add0n.node') throw new Error(`unexpected native host ${name}`);
      currentPort = new MockPort();
      return currentPort;
    },
    onMessage: onMessageEvent,
    onStartup: onStartupEvent,
    onInstalled: onInstalledEvent,
    sendMessage(message: any): Promise<void> {
      broadcasts.push(message);
      return Promise.resolve();
    },
  },
  storage: {
    local: {
      async get(key: string): Promise<Record<string, any>> {
        return { [key]: storage[key] };
      },
      async set(values: Record<string, any>): Promise<void> {
        Object.assign(storage, values);
      },
      async remove(key: string): Promise<void> {
        delete storage[key];
      },
    },
  },
  windows: {
    async create(options: any): Promise<any> {
      const id = nextWindowId++;
      const window = { id, ...options };
      createdWindows.push(window);
      openWindows.set(id, window);
      return window;
    },
    async update(id: number, properties: any): Promise<any> {
      const window = openWindows.get(id);
      if (!window) throw new Error(`No window with id ${id}`);
      Object.assign(window, properties);
      return window;
    },
    async remove(id: number): Promise<void> {
      if (!openWindows.has(id)) throw new Error(`No window with id ${id}`);
      openWindows.delete(id);
      removedWindows.push(id);
      queueMicrotask(() => onWindowRemovedEvent.fire(id));
    },
    onRemoved: onWindowRemovedEvent,
  },
  alarms: {
    async create(name: string, info: any): Promise<void> {
      alarms.set(name, info);
    },
    async clear(name: string): Promise<boolean> {
      return alarms.delete(name);
    },
    onAlarm: onAlarmEvent,
  },
  sidePanel: {
    async setPanelBehavior(_behavior: any): Promise<void> {},
  },
  notifications: {
    async create(id: string, options: any): Promise<string> {
      notificationsCreated.push({ id, options });
      return id;
    },
  },
  contextMenus: {
    removeAll(callback?: () => void): void {
      createdContextMenus.length = 0;
      callback?.();
    },
    create(properties: any, callback?: () => void): string {
      createdContextMenus.push(properties);
      callback?.();
      return String(properties.id);
    },
    onClicked: onContextMenuClickedEvent,
  },
};

function senderFor(page: string): any {
  return { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/${page}` };
}

function sendRpc(message: any, page = 'data/sidepanel/sidepanel.html'): Promise<any> {
  return new Promise((resolveRpc, rejectRpc) => {
    let responded = false;
    const timer = setTimeout(() => {
      if (!responded) rejectRpc(new Error(`RPC timed out: ${message.type}`));
    }, 10_000);
    const sendResponse = (response: any): void => {
      if (responded) return;
      responded = true;
      clearTimeout(timer);
      resolveRpc(response);
    };
    let asyncExpected = false;
    for (const listener of onMessageEvent.listeners) {
      const result = listener(message, senderFor(page), sendResponse);
      if (result === true) asyncExpected = true;
    }
    if (!asyncExpected) {
      // Untrusted/ignored messages never call sendResponse.
      queueMicrotask(() => {
        if (!responded) {
          responded = true;
          clearTimeout(timer);
          resolveRpc(undefined);
        }
      });
    }
  });
}

async function rpcOk<T = any>(message: any, page = 'data/sidepanel/sidepanel.html'): Promise<T> {
  const response = await sendRpc(message, page);
  assert.ok(response, `no response for ${message.type}`);
  assert.equal(response.ok, true, `${message.type} failed: ${JSON.stringify(response.error)}`);
  return response.data as T;
}

async function rpcError(message: any, page = 'data/sidepanel/sidepanel.html'): Promise<{ code: string; message: string }> {
  const response = await sendRpc(message, page);
  assert.ok(response, `no response for ${message.type}`);
  assert.equal(response.ok, false, `${message.type} unexpectedly succeeded`);
  return response.error;
}

async function waitFor<T>(check: () => T | Promise<T>, label: string, timeoutMs = 6000): Promise<NonNullable<T>> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value as NonNullable<T>;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${label}`);
    await sleep(15);
  }
}

function fireAgent(type: string, fields: Record<string, any> = {}): void {
  assert.ok(currentPort, 'native port should be connected');
  currentPort!.onMessage.fire({ source: 'ssh-agent', type, ...fields });
}

function publishedAgentData(): any[] {
  return (currentPort?.sent || [])
    .filter((message) => message?.cmd === 'post-message')
    .map((message) => message.data);
}

async function waitForAgentMessage(predicate: (data: any) => boolean, label: string, timeoutMs = 5000): Promise<any> {
  return waitFor(() => publishedAgentData().find(predicate), label, timeoutMs);
}

function sshString(value: Buffer | string): Buffer {
  const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value;
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length, 0);
  return Buffer.concat([length, bytes]);
}

function readSshString(blob: Buffer, offset: number): { value: Buffer; next: number } {
  const length = blob.readUInt32BE(offset);
  const value = blob.subarray(offset + 4, offset + 4 + length);
  return { value, next: offset + 4 + length };
}

function verifyEd25519Signature(publicBlob: Buffer, data: Buffer, sigBlob: Buffer): void {
  let offset = 0;
  const type = readSshString(publicBlob, offset);
  offset = type.next;
  assert.equal(type.value.toString(), 'ssh-ed25519');
  const pub = readSshString(publicBlob, offset).value;
  assert.equal(pub.length, 32);
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const keyObject = createPublicKey({
    key: Buffer.concat([spkiPrefix, pub]),
    format: 'der',
    type: 'spki',
  });
  const algorithm = readSshString(sigBlob, 0);
  const signature = readSshString(sigBlob, algorithm.next);
  assert.equal(algorithm.value.toString(), 'ssh-ed25519');
  assert.equal(algorithm.next + 4 + signature.value.length, sigBlob.length);
  assert.equal(verifySignature(null, data, keyObject, signature.value), true, 'signature must verify');
}

function makeHostBinding(isForwarding = false): { binding: any; fingerprint: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  const raw = Buffer.from(jwk.x, 'base64url');
  const hostBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(raw)]);
  const fingerprint = 'SHA256:' + createHash('sha256').update(hostBlob).digest('base64').replace(/=+$/, '');
  const sessionId = createHash('sha256').update(`session-for-${fingerprint}`).digest();
  const signature = signData(null, sessionId, privateKey);
  const kexSignature = Buffer.concat([sshString('ssh-ed25519'), sshString(signature)]);
  return {
    fingerprint,
    binding: {
      hostKeyBlob: hostBlob.toString('base64'),
      hostFingerprint: fingerprint,
      hostKeyType: 'ssh-ed25519',
      sessionId: sessionId.toString('base64'),
      kexSignature: kexSignature.toString('base64'),
      isForwarding,
    },
  };
}

function signConfirmWindows(): any[] {
  return createdWindows.filter((window) => window.url.endsWith('/data/confirm/confirm.html'));
}

test('service worker: per-key encryption, native-client agent approvals, destination selections, key decryption, and lock', { timeout: 60_000 }, async () => {
  (globalThis as any).chrome = chromeMock;
  await import('../src/background/service-worker');

  // The transport connects and native-client's script reports ready.
  await waitFor(async () => {
    const response: any = await sendRpc({ type: 'ui:get-state' });
    return response?.ok && response.data.agent.status === 'online';
  }, 'native agent online');

  assert.ok(
    createdContextMenus.some((menu) => menu.id === 'clear-decrypted-keys'
      && menu.title === 'Forget passwords and decrypted keys'
      && Array.isArray(menu.contexts) && menu.contexts.includes('action')),
    'the toolbar action context menu must register the decrypted-key item',
  );
  assert.ok(
    createdContextMenus.some((menu) => menu.id === 'forget-key-selections'
      && menu.title === 'Forget all key selections'
      && Array.isArray(menu.contexts) && menu.contexts.includes('action')),
    'the toolbar action context menu must register the key-selection item',
  );

  const scriptMessage = currentPort!.sent.find((message) => message.cmd === 'script');
  assert.ok(scriptMessage, 'the worker must send native-client a script command');
  assert.equal(scriptMessage.uuid, currentPort!.uuid);
  for (const moduleName of ['net', 'fs', 'path', 'buffer', 'process', 'crypto', 'timers']) {
    assert.ok(scriptMessage.permissions.includes(moduleName), `script permission ${moduleName}`);
  }
  assert.ok(scriptMessage.script.includes('SSH_AGENTC_REQUEST_IDENTITIES'));
  assert.deepEqual(scriptMessage.args, [SOCKET_PATH], 'the configured socket path is passed to the agent');
  assert.ok(!scriptMessage.script.includes('spawn('), 'no helper process should be spawned');

  let state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'none');
  assert.equal(state.autoLockEnabled, false);
  assert.equal(activeAutoLockTimers().length, 0);
  assert.equal('keepassMasterQuery' in state, false);
  assert.deepEqual(state.keepassHelper, {
    defaultId: KEEPASS_HELPER_EXTENSION_IDS.chrome,
    customId: null,
    effectiveId: KEEPASS_HELPER_EXTENSION_IDS.chrome,
  });
  assert.equal(state.agent.ready, true);
  assert.equal(state.agent.socketPath, SOCKET_PATH);
  assert.equal(state.agent.envCommand, `export SSH_AUTH_SOCK='${SOCKET_PATH}'`);
  assert.equal(state.sshAgentSocketPath, SOCKET_PATH);
  assert.equal(storage[SSH_AGENT_SOCKET_PATH_STORAGE_KEY], SOCKET_PATH);

  // The socket path is configurable only from Settings. Saving a valid path
  // restarts the native agent with the new argument; generating replaces it
  // with a fresh unique path.
  const deniedPath = await sendRpc(
    { type: 'ui:update-agent-socket-path', path: '/tmp/denied.sock' },
    'data/sidepanel/sidepanel.html',
  );
  assert.equal(deniedPath, undefined, 'socket path updates must be ignored outside the options page');
  const badPath = await rpcError(
    { type: 'ui:update-agent-socket-path', path: 'relative.sock' },
    'data/options/options.html',
  );
  assert.equal(badPath.code, 'invalid-socket-path');
  const portBeforePathChange = currentPort;
  await rpcOk(
    { type: 'ui:update-agent-socket-path', path: '  /tmp/custom-libre-agent.sock  ' },
    'data/options/options.html',
  );
  const customPort = await waitFor(() => {
    if (!currentPort || currentPort === portBeforePathChange) return null;
    const script = currentPort.sent.find((message) => message.cmd === 'script');
    return script ? { port: currentPort, script } : null;
  }, 'native agent restart on custom path');
  assert.deepEqual(customPort.script.args, ['/tmp/custom-libre-agent.sock']);
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.sshAgentSocketPath, '/tmp/custom-libre-agent.sock');
  assert.equal(storage[SSH_AGENT_SOCKET_PATH_STORAGE_KEY], '/tmp/custom-libre-agent.sock');
  const portBeforeGenerate = currentPort;
  await rpcOk({ type: 'ui:generate-agent-socket-path' }, 'data/options/options.html');
  const generatedPort = await waitFor(() => {
    if (!currentPort || currentPort === portBeforeGenerate) return null;
    const script = currentPort.sent.find((message) => message.cmd === 'script');
    return script ? { port: currentPort, script } : null;
  }, 'native agent restart on generated path');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.match(state.sshAgentSocketPath, /^\/tmp\/libre-ssh-agent-[0-9a-f]{24}\/agent\.sock$/);
  assert.deepEqual(generatedPort.script.args, [state.sshAgentSocketPath]);
  assert.notEqual(state.sshAgentSocketPath, SOCKET_PATH);
  assert.equal(storage[SSH_AGENT_SOCKET_PATH_STORAGE_KEY], state.sshAgentSocketPath);
  // Restore the test path used by the rest of the suite.
  await rpcOk(
    { type: 'ui:update-agent-socket-path', path: SOCKET_PATH },
    'data/options/options.html',
  );
  await waitFor(async () => {
    const result: any = await sendRpc({ type: 'ui:get-state' });
    return result?.ok && result.data.agent.status === 'online' && result.data.sshAgentSocketPath === SOCKET_PATH;
  }, 'native agent restored socket path');

  // KeePassHelper's custom ID is validated, stored outside the vault, and
  // overrides the browser default. The browser default itself stays visible.
  const optionsBadId = await rpcError(
    { type: 'ui:update-keepass-settings', extensionId: 'not-an-extension-id' },
    'data/options/options.html',
  );
  assert.equal(optionsBadId.code, 'invalid-extension-id');
  await rpcOk({ type: 'ui:update-keepass-settings', extensionId: '   ' }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keepassHelper.customId, null);
  assert.equal(state.keepassHelper.effectiveId, KEEPASS_HELPER_EXTENSION_IDS.chrome);
  await rpcOk(
    { type: 'ui:update-keepass-settings', extensionId: `  ${KEEPASS_HELPER_EXTENSION_IDS.edge}  ` },
    'data/options/options.html',
  );
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.deepEqual(state.keepassHelper, {
    defaultId: KEEPASS_HELPER_EXTENSION_IDS.chrome,
    customId: KEEPASS_HELPER_EXTENSION_IDS.edge,
    effectiveId: KEEPASS_HELPER_EXTENSION_IDS.edge,
  });
  assert.deepEqual(storage[APP_PREFERENCES_STORAGE_KEY], {
    version: 1,
    keepassHelperExtensionId: KEEPASS_HELPER_EXTENSION_IDS.edge,
    autoLockEnabled: false,
  });

  // Vault creation policy.
  let error = await rpcError({ type: 'vault:create', password: 'short' });
  assert.equal(error.code, 'weak-password');
  await rpcOk({ type: 'vault:create', password: PASSWORD });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'unlocked');
  assert.equal(state.autoLockEnabled, false);
  assert.equal(activeAutoLockTimers().length, 0, 'unlocking must not arm auto-lock by default');
  assert.equal(state.keys.length, 0);
  assert.equal(storage.vault.format, 3);
  assert.equal('cipher' in storage.vault, false, 'there is no record-wide ciphertext');
  assert.ok(!JSON.stringify(storage.vault).includes(PASSWORD));
  assert.ok(!JSON.stringify(storage.vault).includes('keyCheck' + PASSWORD));

  // Generate an Ed25519 key. Metadata stays readable; only private material
  // is encrypted in its own envelope.
  await rpcOk({ type: 'key:generate', name: 'Test key', keyType: 'ed25519' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keys.length, 1);
  const key = state.keys[0];
  assert.equal(key.name, 'Test key');
  assert.equal(key.algorithm, 'ssh-ed25519');
  assert.match(key.fingerprint, /^SHA256:/);
  const publicBlob = Buffer.from(key.publicKeyLine.trim().split(/\s+/)[1], 'base64');
  const keyBlobB64 = publicBlob.toString('base64');
  const serializedVault = JSON.stringify(storage.vault);
  assert.ok(serializedVault.includes('Test key'), 'key name should stay readable');
  assert.ok(serializedVault.includes(keyBlobB64), 'public key should stay readable');
  assert.ok(!serializedVault.includes('"d"'), 'private key must be encrypted');
  assert.ok(!serializedVault.includes('privateJwk'), 'no plaintext private key fields');
  assert.equal(storage.vault.keys[0].sealedPrivateKey.algorithm, 'aes-256-gcm');
  assert.ok(storage.vault.keys[0].sealedPrivateKey.ciphertext.length > 0);

  // Private-key export: re-enter the master password, side-panel only, and a
  // short-lived one-time ticket before the key text is returned.
  const exportWrongPassword = await rpcError({
    type: 'key:authorize-export',
    id: key.id,
    masterPassword: 'wrong master password',
  });
  assert.equal(exportWrongPassword.code, 'invalid-password');
  const exportFromOptions = await sendRpc(
    { type: 'key:authorize-export', id: key.id, masterPassword: PASSWORD },
    'data/options/options.html',
  );
  assert.equal(exportFromOptions, undefined, 'other extension pages cannot request private-key exports');
  const exportAuth = await rpcOk<any>({ type: 'key:authorize-export', id: key.id, masterPassword: PASSWORD });
  assert.equal(exportAuth.encrypted, false);
  assert.equal(typeof exportAuth.token, 'string');
  assert.ok(exportAuth.token.length > 0);
  const confirmFromOptions = await sendRpc({ type: 'key:confirm-export', token: exportAuth.token }, 'data/options/options.html');
  assert.equal(confirmFromOptions, undefined, 'an ignored page request must not consume the export ticket');
  const exported = await rpcOk<any>({ type: 'key:confirm-export', token: exportAuth.token });
  assert.equal(exported.encrypted, false);
  assert.match(exported.keyText, /^-----BEGIN OPENSSH PRIVATE KEY-----\n/);
  const exportedKey = await parseOpenSshPrivateKey(exported.keyText);
  assert.equal(exportedKey.algorithm, key.algorithm);
  assert.equal(exportedKey.comment, 'Test key');
  assert.equal(Buffer.from(exportedKey.publicBlob).toString('base64'), keyBlobB64);
  assert.equal(inspectOpenSshPrivateKey(exported.keyText).encrypted, false);
  const replayExport = await rpcError({ type: 'key:confirm-export', token: exportAuth.token });
  assert.equal(replayExport.code, 'invalid-export-token');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.ok(!JSON.stringify(state).includes('BEGIN OPENSSH PRIVATE KEY'), 'state must not expose private key text');
  assert.ok(!JSON.stringify(storage.vault).includes('BEGIN OPENSSH PRIVATE KEY'), 'exports are never stored');

  const cancelledAuth = await rpcOk<any>({ type: 'key:authorize-export', id: key.id, masterPassword: PASSWORD });
  await rpcOk({ type: 'key:cancel-export', token: cancelledAuth.token });
  const cancelledConfirm = await rpcError({ type: 'key:confirm-export', token: cancelledAuth.token });
  assert.equal(cancelledConfirm.code, 'invalid-export-token');

  // Locking the vault clears any pending export ticket.
  const lockAuth = await rpcOk<any>({ type: 'key:authorize-export', id: key.id, masterPassword: PASSWORD });
  await rpcOk({ type: 'vault:lock' });
  const lockedConfirm = await rpcError({ type: 'key:confirm-export', token: lockAuth.token });
  assert.equal(lockedConfirm.code, 'vault-locked');
  await rpcOk({ type: 'vault:unlock', password: PASSWORD });
  const clearedConfirm = await rpcError({ type: 'key:confirm-export', token: lockAuth.token });
  assert.equal(clearedConfirm.code, 'invalid-export-token');

  // Identity listing for an unbound client opens the picker with every key and
  // sends nothing until the user chooses.
  const listId = 'a'.repeat(32);
  const conn1 = 'c0ffee01';
  fireAgent('list-request', { id: listId, connectionId: conn1, host: null });
  const unboundWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${listId}`)),
    'unbound picker window',
  );
  const unboundView = await rpcOk<any>({ type: 'select:get-state', requestId: listId }, 'data/select/select.html');
  assert.equal(unboundView.unbound, true);
  assert.equal(unboundView.hostFingerprint, null);
  assert.equal(unboundView.hostKeyType, null);
  assert.equal(unboundView.hostLabel, null);
  assert.deepEqual(unboundView.selectedIds, []);
  assert.equal(unboundView.selectionTimedMinutes, 15);
  assert.equal(unboundView.candidates.length, 1);
  assert.equal(unboundView.candidates[0].id, key.id);
  assert.match(unboundView.warning, /local process/);
  await sleep(50);
  assert.ok(!publishedAgentData().some((m) => m.type === 'identities' && m.id === listId), 'unbound keys wait for user choice');
  await rpcOk({ type: 'select:decide', requestId: listId, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  const identities = await waitForAgentMessage((message) => message.type === 'identities' && message.id === listId, 'identities response');
  assert.deepEqual(identities.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  await waitFor(() => removedWindows.includes(unboundWindow.id), 'unbound picker window closed');
  // Send once is connection-scoped and must not create a destination selection.
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0);

  // The explicit picker choice already approves signing on this connection, so
  // an unprotected key signs without another confirmation window.
  const unboundAutoSignId = 'ab'.repeat(16);
  const unboundAutoData = Buffer.from('unbound picker authorizes this connection');
  const windowsBeforeUnboundAuto = signConfirmWindows().length;
  fireAgent('sign-request', {
    id: unboundAutoSignId, connectionId: conn1, host: null, keyBlob: keyBlobB64,
    data: unboundAutoData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const unboundAutoSigned = await waitForAgentMessage(
    (message) => message.type === 'sign-response' && message.id === unboundAutoSignId,
    'unbound picker auto signed response',
  );
  assert.equal(unboundAutoSigned.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeUnboundAuto, 'send once on an unbound connection skips the confirmation window');
  verifyEd25519Signature(publicBlob, unboundAutoData, Buffer.from(unboundAutoSigned.signature, 'base64'));

  // Locked: empty identities and immediate sign failure, no prompt window.
  await rpcOk({ type: 'vault:lock' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'locked');
  assert.equal(state.keys.length, 1, 'public key metadata remains visible while private keys are locked');
  assert.equal(state.keys[0].name, 'Test key');

  // Settings and key metadata are plaintext, so the options page can change
  // them without unlocking private key material.
  await rpcOk({ type: 'ui:update-settings', settings: { allowForwarding: true } }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'locked');
  assert.equal(state.settings.allowForwarding, true, 'settings update must work while locked');
  assert.equal(storage.vault.settings.allowForwarding, true);
  assert.equal(state.settings.selectionTimedMinutes, 15);
  assert.equal(state.settings.decryptionTimedMinutes, 15);
  await rpcOk({ type: 'ui:update-settings', settings: { selectionTimedMinutes: 240, decryptionTimedMinutes: 60 } }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.settings.selectionTimedMinutes, 240);
  assert.equal(state.settings.decryptionTimedMinutes, 60);
  await rpcOk({ type: 'ui:update-settings', settings: { selectionTimedMinutes: 10, decryptionTimedMinutes: 10 } }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.settings.selectionTimedMinutes, 240, 'invalid timed selection durations are ignored');
  assert.equal(state.settings.decryptionTimedMinutes, 60, 'invalid timed decryption durations are ignored');
  await rpcOk({ type: 'ui:update-settings', settings: { allowForwarding: false } }, 'data/options/options.html');
  await rpcOk({ type: 'key:rename', id: key.id, name: 'Renamed locked' }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'locked');
  assert.equal(state.keys[0].name, 'Renamed locked');
  await rpcOk({ type: 'key:rename', id: key.id, name: 'Test key' }, 'data/options/options.html');
  const lockedListId = 'b'.repeat(32);
  const windowsBeforeLockedList = createdWindows.length;
  fireAgent('list-request', { id: lockedListId, connectionId: 'c0ffee02', host: null });
  const unlockWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes('data/sidepanel/sidepanel.html?unlock=1')),
    'unlock prompt for locked identity request',
  );
  assert.equal(createdWindows.length, windowsBeforeLockedList + 1, 'locked requests share one unlock window');

  const lockedSignId = 'c'.repeat(32);
  fireAgent('sign-request', {
    id: lockedSignId,
    connectionId: 'c0ffee02',
    host: null,
    keyBlob: keyBlobB64,
    data: Buffer.from('locked challenge').toString('base64'),
    flags: 0,
    expiresAt: Date.now() + 60_000,
  });
  await sleep(30);
  assert.ok(!publishedAgentData().some((message) => message.type === 'identities' && message.id === lockedListId), 'locked listing must wait for unlock');
  assert.ok(!publishedAgentData().some((message) => message.type === 'sign-response' && message.id === lockedSignId), 'locked sign must wait for unlock');
  assert.equal(createdWindows.length, windowsBeforeLockedList + 1, 'a second locked request reuses the unlock window');
  assert.equal(signConfirmWindows().length, 0);

  // Wrong password fails and leaves both the unlock prompt and requests pending.
  error = await rpcError({ type: 'vault:unlock', password: 'not the right password' });
  assert.equal(error.code, 'invalid-password');
  await sleep(20);
  assert.equal(openWindows.has(unlockWindow.id), true, 'unlock window stays open after a wrong password');
  assert.ok(!publishedAgentData().some((message) => message.type === 'identities' && message.id === lockedListId));

  // A correct unlock closes the prompt and resumes both requests automatically.
  await rpcOk({ type: 'vault:unlock', password: PASSWORD });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'unlocked');
  assert.equal(state.keys.length, 1);
  await waitFor(() => removedWindows.includes(unlockWindow.id), 'unlock window closed after unlock');
  const resumedPicker = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${lockedListId}`)),
    'resumed locked identity picker',
  );
  assert.ok(resumedPicker, 'unlocked identity request continues to key selection');
  // The queued signature resumed too, but this unbound connection had not yet
  // chosen a key, so it is refused without opening a signing confirmation.
  const lockedSign = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === lockedSignId, 'resumed locked sign refusal');
  assert.equal(lockedSign.ok, false);
  assert.equal(lockedSign.reason, 'not-selected');
  await rpcOk({ type: 'select:decide', requestId: lockedListId, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  const lockedIdentities = await waitForAgentMessage((message) => message.type === 'identities' && message.id === lockedListId, 'resumed locked identities');
  assert.deepEqual(lockedIdentities.keys.map((item: any) => item.comment), ['Test key']);
  assert.equal(signConfirmWindows().length, 0);

  // Locking cleared the previous connection's key selection.
  const postLockSignId = 'd1'.repeat(16);
  fireAgent('sign-request', {
    id: postLockSignId,
    connectionId: conn1,
    host: null,
    keyBlob: keyBlobB64,
    data: Buffer.from('selection should be gone').toString('base64'),
    flags: 0,
    expiresAt: Date.now() + 60_000,
  });
  const postLockSign = await waitForAgentMessage(
    (message) => message.type === 'sign-response' && message.id === postLockSignId,
    'post-lock selection refusal',
  );
  assert.equal(postLockSign.ok, false);
  assert.equal(postLockSign.reason, 'not-selected');

  // Without a picker choice, the "offer all" unbound policy advertises every
  // key but still asks for signature confirmation. The approval tests below
  // use this path.
  await rpcOk({ type: 'ui:update-settings', settings: { unboundPolicy: 'offer-all' } }, 'data/options/options.html');

  // First sign request: prompt opens and blocks until a decision arrives.
  const signId1 = 'd'.repeat(32);
  const data1 = Buffer.from('challenge one');
  fireAgent('sign-request', {
    id: signId1,
    connectionId: conn1,
    host: null,
    keyBlob: keyBlobB64,
    data: data1.toString('base64'),
    flags: 0,
    expiresAt: Date.now() + 60_000,
  });
  await waitFor(() => signConfirmWindows().length === 1, 'confirmation window');
  const window1 = signConfirmWindows()[0];
  assert.ok(window1.url.endsWith('/data/confirm/confirm.html'));
  assert.equal(window1.type, 'popup');
  await sleep(40);
  assert.ok(!publishedAgentData().some((message) => message.type === 'sign-response' && message.id === signId1), 'no signature before approval');

  const view1 = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
  assert.equal(view1.requestId, signId1);
  assert.equal(view1.keyId, key.id);
  assert.equal(view1.keyName, 'Test key');
  assert.equal('keepassQuery' in view1, false);
  assert.equal(view1.keepassHelperId, KEEPASS_HELPER_EXTENSION_IDS.edge);
  assert.equal(view1.timedDecryptionMinutes, 60);
  assert.equal(view1.fingerprint, key.fingerprint);
  assert.equal(view1.algorithm, 'ssh-ed25519');
  assert.equal(view1.queueLength, 1);
  assert.equal(view1.appExe, undefined, 'native-client mode has no application identity');
  assert.equal(view1.canSessionGrant, undefined);

  // Confirm RPCs from the wrong page are ignored.
  const crossPage = await sendRpc({ type: 'confirm:decide', requestId: signId1, decision: 'reject' }, 'data/sidepanel/sidepanel.html');
  assert.equal(crossPage, undefined);
  // Unknown/stale request ids are rejected.
  error = await rpcError({ type: 'confirm:decide', requestId: 'f'.repeat(32), decision: 'reject' }, 'data/confirm/confirm.html');
  assert.equal(error.code, 'inactive-request');

  await rpcOk({ type: 'confirm:decide', requestId: signId1, decision: 'allow-once' }, 'data/confirm/confirm.html');
  const response1 = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === signId1, 'signed response');
  assert.equal(response1.ok, true);
  assert.equal(response1.algorithm, 'ssh-ed25519');
  verifyEd25519Signature(publicBlob, data1, Buffer.from(response1.signature, 'base64'));
  await waitFor(() => removedWindows.includes(window1.id), 'first window closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 0);
  assert.equal(await rpcOk({ type: 'confirm:get-state' }, 'data/confirm/confirm.html'), null);

  // Queue two requests. Rejecting the first advances to the second in the same window.
  const signId2 = 'e'.repeat(32);
  const signId3 = 'f'.repeat(32);
  fireAgent('sign-request', {
    id: signId2, connectionId: conn1, host: null, keyBlob: keyBlobB64, data: Buffer.from('challenge two').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  await waitFor(() => signConfirmWindows().length === 2, 'second confirmation window');
  const window2 = signConfirmWindows()[1];
  fireAgent('sign-request', {
    id: signId3, connectionId: conn1, host: null, keyBlob: keyBlobB64, data: Buffer.from('challenge three').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const queuedView = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.queueLength === 2 ? view : null;
  }, 'queued view');
  assert.equal(queuedView.requestId, signId2);
  await rpcOk({ type: 'confirm:decide', requestId: signId2, decision: 'reject' }, 'data/confirm/confirm.html');
  const rejected = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === signId2, 'rejected response');
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, 'rejected');
  const nextView = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === signId3 ? view : null;
  }, 'next queued request');
  assert.equal(nextView.queueLength, 1);
  assert.equal(openWindows.has(window2.id), true, 'window stays open for the next request');
  await rpcOk({ type: 'confirm:decide', requestId: signId3, decision: 'allow-once' }, 'data/confirm/confirm.html');
  const response3 = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === signId3, 'third signed response');
  assert.equal(response3.ok, true);
  await waitFor(() => removedWindows.includes(window2.id), 'second window closed');

  // Closing the confirmation window denies the pending request and opens no new prompt.
  const signId4 = '1'.repeat(32);
  fireAgent('sign-request', {
    id: signId4, connectionId: conn1, host: null, keyBlob: keyBlobB64, data: Buffer.from('challenge four').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  await waitFor(() => signConfirmWindows().length === 3, 'third confirmation window');
  const window3 = signConfirmWindows()[2];
  const view4 = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
  assert.equal(view4.requestId, signId4);
  // Simulate the user closing the popup: remove the window and emit onRemoved.
  openWindows.delete(window3.id);
  removedWindows.push(window3.id);
  onWindowRemovedEvent.fire(window3.id);
  const closedResponse = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === signId4, 'window-close denial');
  assert.equal(closedResponse.ok, false);
  assert.equal(closedResponse.reason, 'window-closed');
  await sleep(40);
  assert.equal(signConfirmWindows().length, 3, 'no new prompt should open after the user closed the window');
  assert.equal(await rpcOk({ type: 'confirm:get-state' }, 'data/confirm/confirm.html'), null);

  // A client disconnect cancels its pending prompt.
  const signId5 = '2'.repeat(32);
  fireAgent('sign-request', {
    id: signId5, connectionId: conn1, host: null, keyBlob: keyBlobB64, data: Buffer.from('challenge five').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  await waitFor(() => signConfirmWindows().length === 4, 'fourth confirmation window');
  const window4 = signConfirmWindows()[3];
  fireAgent('cancelled', { id: signId5, reason: 'client-disconnected' });
  await waitFor(async () => (await rpcOk({ type: 'confirm:get-state' }, 'data/confirm/confirm.html')) === null, 'cancelled prompt removed');
  await waitFor(() => removedWindows.includes(window4.id), 'cancelled window closed');
  assert.ok(!publishedAgentData().some((message) => message.type === 'sign-response' && message.id === signId5), 'cancelled request must not get a sign response');

  // Unprotected keys have no reusable signing approval. Every signature opens
  // a confirmation window, and the password-decryption choices do not apply.
  const beforeRepeatWindows = signConfirmWindows().length;
  const signId6 = '3'.repeat(32);
  const data6 = Buffer.from('challenge six');
  fireAgent('sign-request', {
    id: signId6, connectionId: conn1, host: null, keyBlob: keyBlobB64, data: data6.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  await waitFor(() => signConfirmWindows().length === beforeRepeatWindows + 1, 'repeat signing prompt');
  const view6 = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === signId6 ? view : null;
  }, 'repeat signing prompt state');
  assert.equal(view6.passphraseProtected, false);
  assert.equal(view6.keyPasswordCached, false);
  assert.equal(view6.timedDecryptionMinutes, 60);
  const notProtectedSession = await rpcError(
    { type: 'confirm:decide', requestId: signId6, decision: 'allow-session' },
    'data/confirm/confirm.html',
  );
  assert.equal(notProtectedSession.code, 'invalid-decision', 'unprotected keys have no decryption lifetime to choose');
  await rpcOk({ type: 'confirm:decide', requestId: signId6, decision: 'allow-once' }, 'data/confirm/confirm.html');
  const response6 = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === signId6, 'repeat signed response');
  assert.equal(response6.ok, true);
  verifyEd25519Signature(publicBlob, data6, Buffer.from(response6.signature, 'base64'));

  const signId7 = '4'.repeat(32);
  fireAgent('sign-request', {
    id: signId7, connectionId: conn1, host: null, keyBlob: keyBlobB64, data: Buffer.from('challenge seven').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  await waitFor(() => signConfirmWindows().length === beforeRepeatWindows + 2, 'second repeat signing prompt');
  const view7 = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === signId7 ? view : null;
  }, 'second repeat prompt state');
  assert.equal(view7.passphraseProtected, false);
  await rpcOk({ type: 'confirm:decide', requestId: signId7, decision: 'reject' }, 'data/confirm/confirm.html');
  const response7 = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === signId7, 'second repeat rejection');
  assert.equal(response7.ok, false);
  assert.equal(response7.reason, 'rejected');

  // Unsupported RSA flags and unknown keys fail without prompting.
  const windowsBeforeInvalid = signConfirmWindows().length;
  const badFlagsId = '5'.repeat(32);
  fireAgent('sign-request', {
    id: badFlagsId, connectionId: conn1, host: null, keyBlob: keyBlobB64, data: Buffer.from('bad flags').toString('base64'), flags: 2, expiresAt: Date.now() + 60_000,
  });
  const badFlags = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === badFlagsId, 'bad flags refusal');
  assert.equal(badFlags.ok, false);
  assert.equal(badFlags.reason, 'unsupported-flags');
  const unknownKeyId = '6'.repeat(32);
  fireAgent('sign-request', {
    id: unknownKeyId, connectionId: conn1, host: null, keyBlob: Buffer.from('not a real public key').toString('base64'), data: Buffer.from('x').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const unknownKey = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === unknownKeyId, 'unknown key refusal');
  assert.equal(unknownKey.ok, false);
  assert.equal(unknownKey.reason, 'unknown-key');
  assert.equal(signConfirmWindows().length, windowsBeforeInvalid);

  const windowsAfterTimedTests = signConfirmWindows().length;

  await rpcOk({ type: 'vault:lock' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'locked');
  assert.equal(storage.vault.keys[0].sealedPrivateKey.algorithm, 'aes-256-gcm');

  // Locked requests resume into signing confirmation. Cancellation and closing
  // the unlock prompt clean up held requests without reopening in a loop.
  await rpcOk({ type: 'ui:update-settings', settings: { unboundPolicy: 'offer-all' } }, 'data/options/options.html');
  const cancelledSignId = 'e1'.repeat(16);
  fireAgent('sign-request', {
    id: cancelledSignId,
    connectionId: conn1,
    host: null,
    keyBlob: keyBlobB64,
    data: Buffer.from('cancelled while locked').toString('base64'),
    flags: 0,
    expiresAt: Date.now() + 60_000,
  });
  const cancelledUnlockWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes('data/sidepanel/sidepanel.html?unlock=1') && openWindows.has(w.id)),
    'unlock window for cancelled sign',
  );
  fireAgent('cancelled', { id: cancelledSignId, reason: 'client-disconnected' });
  await waitFor(() => removedWindows.includes(cancelledUnlockWindow.id), 'unlock window closed after cancellation');
  assert.ok(!publishedAgentData().some((message) => message.type === 'sign-response' && message.id === cancelledSignId), 'cancelled request gets no response');

  const closedSignId = 'e2'.repeat(16);
  fireAgent('sign-request', {
    id: closedSignId,
    connectionId: conn1,
    host: null,
    keyBlob: keyBlobB64,
    data: Buffer.from('closed unlock prompt').toString('base64'),
    flags: 0,
    expiresAt: Date.now() + 60_000,
  });
  const closedUnlockWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes('data/sidepanel/sidepanel.html?unlock=1') && openWindows.has(w.id)),
    'unlock window for closed prompt',
  );
  // Simulate the user closing the unlock popup.
  openWindows.delete(closedUnlockWindow.id);
  removedWindows.push(closedUnlockWindow.id);
  onWindowRemovedEvent.fire(closedUnlockWindow.id);
  const closedSign = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === closedSignId, 'sign refused by closed unlock prompt');
  assert.equal(closedSign.ok, false);
  assert.equal(closedSign.reason, 'locked');
  const windowsAfterClose = createdWindows.length;
  await sleep(30);
  assert.equal(createdWindows.length, windowsAfterClose, 'closing the unlock prompt must not reopen it immediately');

  const resumedSignId = 'e3'.repeat(16);
  const resumedData = Buffer.from('resumed locked sign');
  fireAgent('sign-request', {
    id: resumedSignId,
    connectionId: conn1,
    host: null,
    keyBlob: keyBlobB64,
    data: resumedData.toString('base64'),
    flags: 0,
    expiresAt: Date.now() + 60_000,
  });
  const resumedUnlockWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes('data/sidepanel/sidepanel.html?unlock=1') && openWindows.has(w.id)),
    'unlock window for resumed sign',
  );
  await rpcOk({ type: 'vault:unlock', password: PASSWORD });
  await waitFor(() => removedWindows.includes(resumedUnlockWindow.id), 'unlock window closed after resumed unlock');
  const resumedView = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === resumedSignId ? view : null;
  }, 'sign confirmation resumed after unlock');
  assert.equal(resumedView.keyName, 'Test key');
  await rpcOk({ type: 'confirm:decide', requestId: resumedSignId, decision: 'allow-once' }, 'data/confirm/confirm.html');
  const resumedResponse = await waitForAgentMessage((message) => message.type === 'sign-response' && message.id === resumedSignId, 'signature after unlock');
  assert.equal(resumedResponse.ok, true);
  verifyEd25519Signature(publicBlob, resumedData, Buffer.from(resumedResponse.signature, 'base64'));
  await rpcOk({ type: 'ui:update-settings', settings: { unboundPolicy: 'ask' } }, 'data/options/options.html');

  // --- destination-aware key selection -------------------------------------
  const hostA = makeHostBinding();
  const selectConn = 'aa11bb22';
  const selectId1 = 'a1'.repeat(16);
  fireAgent('list-request', { id: selectId1, connectionId: selectConn, host: hostA.binding });

  const selectWindow1 = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${selectId1}`)),
    'first destination window',
  );
  assert.equal(selectWindow1.type, 'popup');
  // Only the dedicated destination page may read or answer a selection.
  assert.equal(await sendRpc({ type: 'select:get-state', requestId: selectId1 }, 'data/sidepanel/sidepanel.html'), undefined);
  assert.equal(await sendRpc({ type: 'select:decide', requestId: selectId1, keyIds: [key.id], action: 'send-once' }, 'data/sidepanel/sidepanel.html'), undefined);
  const selection1 = await rpcOk<any>({ type: 'select:get-state', requestId: selectId1 }, 'data/select/select.html');
  assert.equal(selection1.unbound, false);
  assert.equal(selection1.hostFingerprint, hostA.fingerprint);
  assert.equal(selection1.hostKeyType, 'ssh-ed25519');
  assert.equal(selection1.hostLabel, null);
  assert.equal(selection1.selectionTimedMinutes, 240);
  assert.equal(selection1.rememberDefault, undefined, 'there is no permanent remember option');
  assert.equal(selection1.keepassHelperId, undefined, 'selection never asks for key passwords');
  assert.deepEqual(selection1.selectedIds, []);
  assert.equal(selection1.candidates.length, 1);
  assert.equal(selection1.candidates[0].id, key.id);
  assert.equal(selection1.candidates[0].createdAt, key.createdAt, 'picker candidates expose creation time for sorting');
  assert.equal(SELECT_TIMEOUT_MS, 120_000);
  assert.ok(
    selection1.expiresAt >= Date.now() + SELECT_TIMEOUT_MS - 5000,
    'destination prompts must stay open for two minutes',
  );

  // No identities reach the client before the user chooses.
  await sleep(50);
  assert.ok(!publishedAgentData().some((m) => m.type === 'identities' && m.id === selectId1));

  const unknownChoice = await rpcError(
    { type: 'select:decide', requestId: selectId1, keyIds: ['not-a-candidate'], action: 'send-once' },
    'data/select/select.html',
  );
  assert.equal(unknownChoice.code, 'invalid-selection');
  const badAction = await rpcError(
    { type: 'select:decide', requestId: selectId1, keyIds: [key.id], action: 'allow-session' },
    'data/select/select.html',
  );
  assert.equal(badAction.code, 'invalid-decision');

  await rpcOk({ type: 'select:decide', requestId: selectId1, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  const selectedIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === selectId1,
    'selected identities',
  );
  assert.deepEqual(selectedIdentities.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  await waitFor(() => removedWindows.includes(selectWindow1.id), 'first destination window closed');
  assert.deepEqual(
    storage[DESTINATION_KEY_MEMORY_STORAGE_KEY]?.destinations?.[hostA.fingerprint]?.keyIds,
    [key.id],
    'the last choice is stored per destination fingerprint',
  );

  // Send once is connection-scoped: no destination selection is stored and the
  // next connection asks again, with the last choice already selected.
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0);
  assert.equal(state.decryptedKeys.length, 0, 'selection never decrypts keys');
  const selectConn2 = 'aa11bb23';
  const selectId2 = 'a2'.repeat(16);
  fireAgent('list-request', { id: selectId2, connectionId: selectConn2, host: hostA.binding });
  const selectWindow2 = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${selectId2}`)),
    'second destination window',
  );
  const selection2 = await rpcOk<any>({ type: 'select:get-state', requestId: selectId2 }, 'data/select/select.html');
  assert.deepEqual(selection2.selectedIds, [key.id], 'the last keys sent to a destination are selected again');
  await rpcOk({ type: 'select:decide', requestId: selectId2, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === selectId2, 'second destination identities');
  await waitFor(() => removedWindows.includes(selectWindow2.id), 'second destination window closed');

  // The per-connection selection is enforced: the unselected key is refused,
  // while the chosen key proceeds to normal signature approval.
  await rpcOk({ type: 'key:generate', name: 'Second key', keyType: 'ed25519' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keys.length, 2);
  const secondKey = state.keys.find((item: any) => item.name === 'Second key');
  assert.ok(secondKey, 'second key must be listed');
  const secondPublicBlob = Buffer.from(secondKey.publicKeyLine.trim().split(/\s+/)[1], 'base64');
  const secondKeyBlobB64 = secondPublicBlob.toString('base64');

  const perConnHost = makeHostBinding();
  const selectConn3 = 'aa11bb40';
  const selectId3 = 'ac'.repeat(16);
  fireAgent('list-request', { id: selectId3, connectionId: selectConn3, host: perConnHost.binding });
  const perConnWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${selectId3}`)),
    'per-connection destination window',
  );
  const selection3 = await rpcOk<any>({ type: 'select:get-state', requestId: selectId3 }, 'data/select/select.html');
  assert.equal(selection3.candidates.length, 2);
  assert.deepEqual(selection3.selectedIds, [], 'a destination never used before starts with nothing selected');
  await rpcOk({ type: 'select:decide', requestId: selectId3, keyIds: [secondKey.id], action: 'send-once' }, 'data/select/select.html');
  const secondIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === selectId3,
    'second key identities',
  );
  assert.deepEqual(secondIdentities.keys, [{ blob: secondKeyBlobB64, comment: 'Second key' }]);
  await waitFor(() => removedWindows.includes(perConnWindow.id), 'per-connection picker closed');

  const unselectedSignId = 'ad'.repeat(16);
  fireAgent('sign-request', {
    id: unselectedSignId, connectionId: selectConn3, host: perConnHost.binding, keyBlob: keyBlobB64,
    data: Buffer.from('not selected for this connection').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const deselected = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === unselectedSignId,
    'deselected key refusal',
  );
  assert.equal(deselected.ok, false);
  assert.equal(deselected.reason, 'not-selected');

  const secondSignId = 'ae'.repeat(16);
  const secondData = Buffer.from('second key connection challenge');
  const windowsBeforeSecondSign = signConfirmWindows().length;
  fireAgent('sign-request', {
    id: secondSignId, connectionId: selectConn3, host: perConnHost.binding, keyBlob: secondKeyBlobB64,
    data: secondData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const secondSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === secondSignId,
    'second key signed response',
  );
  assert.equal(secondSigned.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeSecondSign, 'send once authorizes signing for this connection');
  verifyEd25519Signature(secondPublicBlob, secondData, Buffer.from(secondSigned.signature, 'base64'));

  // Closing the connection ends the picker authorization.
  fireAgent('connection-closed', { connectionId: selectConn3 });
  const closedConnSignId = 'a9'.repeat(16);
  fireAgent('sign-request', {
    id: closedConnSignId, connectionId: selectConn3, host: perConnHost.binding, keyBlob: secondKeyBlobB64,
    data: Buffer.from('closed connection').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const closedConnSign = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === closedConnSignId,
    'closed connection refusal',
  );
  assert.equal(closedConnSign.ok, false);
  assert.equal(closedConnSign.reason, 'not-selected');

  await rpcOk({ type: 'key:delete', id: secondKey.id });

  // The remembered key was deleted, so the next picker for that destination
  // opens with nothing selected instead of referring to a missing key.
  const deletedConn = 'aa11bb41';
  const deletedListId = 'af'.repeat(16);
  fireAgent('list-request', { id: deletedListId, connectionId: deletedConn, host: perConnHost.binding });
  const deletedWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${deletedListId}`)),
    'picker after remembered key deletion',
  );
  const deletedView = await rpcOk<any>({ type: 'select:get-state', requestId: deletedListId }, 'data/select/select.html');
  assert.deepEqual(deletedView.selectedIds, [], 'a remembered key that was deleted is not selected');
  await rpcOk({ type: 'select:decide', requestId: deletedListId, keyIds: [], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === deletedListId, 'denied after remembered key deletion');
  await waitFor(() => removedWindows.includes(deletedWindow.id), 'picker after remembered key deletion closed');

  // Session destination selection: keys are stored per destination and future
  // connections skip the picker, but every signature is still confirmed.
  const sessionHost = makeHostBinding();
  const sessionConn1 = 'dd11aa21';
  const sessionListId1 = '81'.repeat(16);
  fireAgent('list-request', { id: sessionListId1, connectionId: sessionConn1, host: sessionHost.binding });
  const sessionWindow1 = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${sessionListId1}`)),
    'session selection picker',
  );
  await rpcOk({ type: 'select:decide', requestId: sessionListId1, keyIds: [key.id], action: 'send-session' }, 'data/select/select.html');
  const sessionIdentities1 = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === sessionListId1,
    'session selection identities',
  );
  assert.deepEqual(sessionIdentities1.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  await waitFor(() => removedWindows.includes(sessionWindow1.id), 'session selection picker closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 1);
  assert.equal(state.destinationSelections[0].fingerprint, sessionHost.fingerprint);
  assert.equal(state.destinationSelections[0].mode, 'session');
  assert.equal(state.destinationSelections[0].expiresAt, null);
  assert.deepEqual(state.destinationSelections[0].keyIds, [key.id]);
  assert.deepEqual(state.destinationSelections[0].keyNames, ['Test key']);
  assert.equal(state.decryptedKeys.length, 0, 'a session selection must not create decryption grants');

  const sessionConn2 = 'dd11aa22';
  const sessionListId2 = '82'.repeat(16);
  const windowsBeforeSessionQuiet = createdWindows.length;
  fireAgent('list-request', { id: sessionListId2, connectionId: sessionConn2, host: sessionHost.binding });
  const sessionIdentities2 = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === sessionListId2,
    'session selection quiet identities',
  );
  assert.deepEqual(sessionIdentities2.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  assert.equal(createdWindows.length, windowsBeforeSessionQuiet, 'session selection skips the picker');

  const sessionSignId = '83'.repeat(16);
  const sessionSignData = Buffer.from('session selection authorizes signatures');
  const windowsBeforeSessionSign = signConfirmWindows().length;
  fireAgent('sign-request', {
    id: sessionSignId, connectionId: sessionConn2, host: sessionHost.binding, keyBlob: keyBlobB64,
    data: sessionSignData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const sessionSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === sessionSignId,
    'session selection signed response',
  );
  assert.equal(sessionSigned.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeSessionSign, 'active session selection signs without a confirmation window');
  assert.equal(await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html'), null);
  verifyEd25519Signature(publicBlob, sessionSignData, Buffer.from(sessionSigned.signature, 'base64'));

  // Removing the selection from Settings brings the picker back.
  await rpcOk({ type: 'ui:remove-destination-selection', fingerprint: sessionHost.fingerprint }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0);

  // Once the destination selection is gone, the same key asks for approval again.
  const removedSignId = 'e7'.repeat(16);
  fireAgent('sign-request', {
    id: removedSignId, connectionId: sessionConn2, host: sessionHost.binding, keyBlob: keyBlobB64,
    data: Buffer.from('session selection removed still confirms').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const removedSignView = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === removedSignId ? view : null;
  }, 'confirmation after destination selection removal');
  assert.equal(removedSignView.hostFingerprint, sessionHost.fingerprint);
  await rpcOk({ type: 'confirm:decide', requestId: removedSignId, decision: 'reject' }, 'data/confirm/confirm.html');
  await waitForAgentMessage((m) => m.type === 'sign-response' && m.id === removedSignId, 'rejected after selection removal');
  const sessionConn3 = 'dd11aa23';
  const sessionListId3 = '84'.repeat(16);
  fireAgent('list-request', { id: sessionListId3, connectionId: sessionConn3, host: sessionHost.binding });
  const sessionWindow3 = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${sessionListId3}`)),
    'picker after selection removal',
  );
  const sessionView3 = await rpcOk<any>({ type: 'select:get-state', requestId: sessionListId3 }, 'data/select/select.html');
  assert.deepEqual(sessionView3.selectedIds, [key.id], 'removing a selection keeps the last-choice default');
  await rpcOk({ type: 'select:decide', requestId: sessionListId3, keyIds: [], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === sessionListId3, 'denied after selection removal');
  await waitFor(() => removedWindows.includes(sessionWindow3.id), 'picker after removal closed');

  // Denying (or an empty selection) does not overwrite the remembered keys.
  const sessionConn4 = 'dd11aa24';
  const sessionListId4 = '85'.repeat(16);
  fireAgent('list-request', { id: sessionListId4, connectionId: sessionConn4, host: sessionHost.binding });
  const sessionWindow4 = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${sessionListId4}`)),
    'picker after denied selection',
  );
  const sessionView4 = await rpcOk<any>({ type: 'select:get-state', requestId: sessionListId4 }, 'data/select/select.html');
  assert.deepEqual(sessionView4.selectedIds, [key.id], 'denying leaves the remembered keys unchanged');
  await rpcOk({ type: 'select:decide', requestId: sessionListId4, keyIds: [], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === sessionListId4, 'denied after denied selection');
  await waitFor(() => removedWindows.includes(sessionWindow4.id), 'picker after denied selection closed');

  // Timed destination selection: keys are stored for the timer and the picker
  // is skipped until the selection expires.
  const timedHost = makeHostBinding();
  const timedConn1 = 'dd11bb21';
  const timedListId1 = '86'.repeat(16);
  fireAgent('list-request', { id: timedListId1, connectionId: timedConn1, host: timedHost.binding });
  const timedWindow1 = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${timedListId1}`)),
    'timed destination picker',
  );
  for (const durationMinutes of [undefined, 1, 10, 300, -15, 15.5, '15', null]) {
    const invalid = await rpcError({
      type: 'select:decide',
      requestId: timedListId1,
      keyIds: [key.id],
      action: 'send-timed',
      ...(durationMinutes !== undefined ? { durationMinutes } : {}),
    }, 'data/select/select.html');
    assert.equal(invalid.code, 'invalid-duration', `duration ${String(durationMinutes)} must be rejected`);
  }
  await rpcOk({
    type: 'select:decide',
    requestId: timedListId1,
    keyIds: [key.id],
    action: 'send-timed',
    durationMinutes: 5,
  }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === timedListId1, 'timed destination identities');
  await waitFor(() => removedWindows.includes(timedWindow1.id), 'timed destination picker closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 1);
  assert.equal(state.destinationSelections[0].fingerprint, timedHost.fingerprint);
  assert.equal(state.destinationSelections[0].mode, 'timed');
  assert.equal(state.destinationSelections[0].expiresAt, state.destinationSelections[0].startedAt + 5 * 60_000);
  assert.equal(state.decryptedKeys.length, 0, 'a timed selection must not create decryption grants');
  assert.equal(activeGrantTimers().length, 1);
  assert.equal(activeGrantTimers()[0].delay, 5 * 60_000);

  const timedConn2 = 'dd11bb22';
  const timedListId2 = '87'.repeat(16);
  const windowsBeforeTimedQuiet = createdWindows.length;
  fireAgent('list-request', { id: timedListId2, connectionId: timedConn2, host: timedHost.binding });
  const timedIdentities2 = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === timedListId2,
    'timed destination quiet identities',
  );
  assert.deepEqual(timedIdentities2.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  assert.equal(createdWindows.length, windowsBeforeTimedQuiet, 'timed selection skips the picker');

  const timedSignId = '9a'.repeat(16);
  const timedSignData = Buffer.from('timed selection authorizes signatures');
  const windowsBeforeTimedSign = signConfirmWindows().length;
  fireAgent('sign-request', {
    id: timedSignId, connectionId: timedConn2, host: timedHost.binding, keyBlob: keyBlobB64,
    data: timedSignData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const timedSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === timedSignId,
    'timed selection signed response',
  );
  assert.equal(timedSigned.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeTimedSign, 'active timed selection signs without a confirmation window');
  verifyEd25519Signature(publicBlob, timedSignData, Buffer.from(timedSigned.signature, 'base64'));

  // Expiry removes the selection even before the timer callback runs.
  monotonicOffsetMs += 5 * 60_000;
  const timedConn3 = 'dd11bb23';
  const timedListId3 = '89'.repeat(16);
  fireAgent('list-request', { id: timedListId3, connectionId: timedConn3, host: timedHost.binding });
  const expiredTimedWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${timedListId3}`)),
    'picker after timed destination expiry',
  );
  const expiredTimedView = await rpcOk<any>({ type: 'select:get-state', requestId: timedListId3 }, 'data/select/select.html');
  assert.deepEqual(expiredTimedView.selectedIds, [key.id], 'expired timed grants still preselect the last choice but advertise nothing until the user sends');
  await rpcOk({ type: 'select:decide', requestId: timedListId3, keyIds: [], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === timedListId3, 'expired timed destination denial');
  await waitFor(() => removedWindows.includes(expiredTimedWindow.id), 'expired timed picker closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0, 'expired destination selection must be removed');
  assert.equal(activeGrantTimers().length, 0, 'expired selection timer must be cancelled');

  // After the timed grant expires, the same key asks for approval again.
  const expiredSignId = 'e4'.repeat(16);
  fireAgent('sign-request', {
    id: expiredSignId, connectionId: timedConn2, host: timedHost.binding, keyBlob: keyBlobB64,
    data: Buffer.from('timed selection expired still confirms').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const expiredSignView = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === expiredSignId ? view : null;
  }, 'confirmation after timed destination expiry');
  assert.equal(expiredSignView.hostFingerprint, timedHost.fingerprint);
  await rpcOk({ type: 'confirm:decide', requestId: expiredSignId, decision: 'reject' }, 'data/confirm/confirm.html');
  await waitForAgentMessage((m) => m.type === 'sign-response' && m.id === expiredSignId, 'rejected after timed expiry');

  // A fresh destination asks, and its send-once choice authorizes signing for
  // that connection without another confirmation window.
  const hostB = makeHostBinding();
  const chosenSignConn = 'aa11bb2b';
  const chosenListId = 'a4'.repeat(16);
  fireAgent('list-request', { id: chosenListId, connectionId: chosenSignConn, host: hostB.binding });
  const chosenWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${chosenListId}`)),
    'chosen destination window',
  );
  await rpcOk({ type: 'select:decide', requestId: chosenListId, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  await waitFor(() => removedWindows.includes(chosenWindow.id), 'chosen destination window closed');
  const chosenSignId = 'a5'.repeat(16);
  const chosenData = Buffer.from('chosen destination challenge');
  const windowsBeforeChosenSign = signConfirmWindows().length;
  fireAgent('sign-request', {
    id: chosenSignId, connectionId: chosenSignConn, host: hostB.binding, keyBlob: keyBlobB64,
    data: chosenData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const chosenSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === chosenSignId,
    'chosen destination signed response',
  );
  assert.equal(chosenSigned.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeChosenSign, 'send once signs this connection without a confirmation window');
  verifyEd25519Signature(publicBlob, chosenData, Buffer.from(chosenSigned.signature, 'base64'));

  // Signing with a key not selected for a destination is refused without a prompt.
  const windowsBeforeEnforced = createdWindows.length;
  const unselectedSignId2 = 'a3'.repeat(16);
  fireAgent('sign-request', {
    id: unselectedSignId2, connectionId: 'aa11bb24', host: hostB.binding, keyBlob: keyBlobB64,
    data: Buffer.from('not chosen').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const unselected = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === unselectedSignId2,
    'not-selected refusal',
  );
  assert.equal(unselected.ok, false);
  assert.equal(unselected.reason, 'not-selected');
  assert.equal(createdWindows.length, windowsBeforeEnforced);

  // A forged host signature makes the binding untrusted; the connection is
  // treated as unbound and opens the unidentified-client picker.
  const forged = { ...makeHostBinding().binding, kexSignature: hostB.binding.kexSignature };
  const forgedId = 'a6'.repeat(16);
  fireAgent('list-request', { id: forgedId, connectionId: 'aa11bb25', host: forged });
  const forgedWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${forgedId}`)),
    'forged binding unbound picker',
  );
  const forgedView = await rpcOk<any>({ type: 'select:get-state', requestId: forgedId }, 'data/select/select.html');
  assert.equal(forgedView.unbound, true);
  assert.equal(forgedView.hostFingerprint, null);
  assert.equal(forgedView.hostKeyType, null);
  assert.deepEqual(forgedView.selectedIds, []);
  assert.match(forgedView.warning, /local process/);
  const forgedSession = await rpcError(
    { type: 'select:decide', requestId: forgedId, keyIds: [key.id], action: 'send-session' },
    'data/select/select.html',
  );
  assert.equal(forgedSession.code, 'invalid-selection', 'unidentified clients cannot get a destination selection');
  await rpcOk({ type: 'select:decide', requestId: forgedId, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  const forgedIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === forgedId,
    'forged binding identities',
  );
  assert.deepEqual(forgedIdentities.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  await waitFor(() => removedWindows.includes(forgedWindow.id), 'forged binding picker closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0, 'a forged binding must not create a destination selection');

  // Forwarded connections get nothing unless explicitly allowed.
  const forwardingHost = makeHostBinding(true);
  const forwardingId = 'a7'.repeat(16);
  fireAgent('list-request', { id: forwardingId, connectionId: 'aa11bb26', host: forwardingHost.binding });
  const forwardingIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === forwardingId,
    'forwarded identities',
  );
  assert.deepEqual(forwardingIdentities.keys, []);
  const forwardingSignId = 'a8'.repeat(16);
  fireAgent('sign-request', {
    id: forwardingSignId, connectionId: 'aa11bb26', host: forwardingHost.binding, keyBlob: keyBlobB64,
    data: Buffer.from('forwarded').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const forwardingSign = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === forwardingSignId,
    'forwarding refusal',
  );
  assert.equal(forwardingSign.ok, false);
  assert.equal(forwardingSign.reason, 'forwarding-denied');

  // Every new destination asks.
  const firstContactId = 'b1'.repeat(16);
  fireAgent('list-request', { id: firstContactId, connectionId: 'aa11bb28', host: hostB.binding });
  const firstContactWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${firstContactId}`)),
    'fresh destination asks',
  );

  // Closing the destination prompt denies without keys.
  openWindows.delete(firstContactWindow.id);
  removedWindows.push(firstContactWindow.id);
  onWindowRemovedEvent.fire(firstContactWindow.id);
  const closedSelection = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === firstContactId,
    'closed selection identities',
  );
  assert.deepEqual(closedSelection.keys, []);

  // Unbound policy 'none' stops ssh-add style clients from seeing keys and
  // does not open a picker.
  await rpcOk({ type: 'ui:update-settings', settings: { unboundPolicy: 'none' } });
  const noneId = 'b2'.repeat(16);
  const windowsBeforeNone = createdWindows.length;
  fireAgent('list-request', { id: noneId, connectionId: 'aa11bb29', host: null });
  const noneIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === noneId,
    'unbound none identities',
  );
  assert.deepEqual(noneIdentities.keys, []);
  assert.equal(createdWindows.length, windowsBeforeNone, 'unbound policy none must not open a picker');

  // Unidentified clients open the picker when the policy is ask.
  await rpcOk({ type: 'ui:update-settings', settings: { unboundPolicy: 'ask' } });
  const unboundQuietId = 'b4'.repeat(16);
  fireAgent('list-request', { id: unboundQuietId, connectionId: 'aa11bb2d', host: null });
  const unboundQuietWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${unboundQuietId}`)),
    'unbound still asks',
  );
  const unboundQuietView = await rpcOk<any>({ type: 'select:get-state', requestId: unboundQuietId }, 'data/select/select.html');
  assert.equal(unboundQuietView.unbound, true);
  assert.equal(unboundQuietView.hostFingerprint, null);
  assert.deepEqual(unboundQuietView.selectedIds, []);
  assert.equal(unboundQuietView.candidates.length, 1);
  const unboundSession = await rpcError({
    type: 'select:decide',
    requestId: unboundQuietId,
    keyIds: [key.id],
    action: 'send-session',
  }, 'data/select/select.html');
  assert.equal(unboundSession.code, 'invalid-selection', 'unidentified clients cannot get session destination selections');
  await rpcOk({ type: 'select:decide', requestId: unboundQuietId, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  const unboundQuietIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === unboundQuietId,
    'unbound quiet identities',
  );
  assert.deepEqual(unboundQuietIdentities.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  await waitFor(() => removedWindows.includes(unboundQuietWindow.id), 'unbound quiet picker closed');

  // "Offer all keys" lists every unlocked key without a picker. Signing still
  // requires normal confirmation.
  await rpcOk({ type: 'ui:update-settings', settings: { unboundPolicy: 'offer-all' } });
  const offerAllConn = 'aa11bb2e';
  const offerAllId = 'b5'.repeat(16);
  const windowsBeforeOfferAll = createdWindows.length;
  fireAgent('list-request', { id: offerAllId, connectionId: offerAllConn, host: null });
  const offerAllIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === offerAllId,
    'unbound offer-all identities',
  );
  assert.deepEqual(offerAllIdentities.keys, [{ blob: keyBlobB64, comment: 'Test key' }]);
  assert.equal(createdWindows.length, windowsBeforeOfferAll, 'offer-all policy must not open a picker');

  const offerAllSignId = 'b6'.repeat(16);
  const offerAllData = Buffer.from('offer all challenge');
  fireAgent('sign-request', {
    id: offerAllSignId, connectionId: offerAllConn, host: null, keyBlob: keyBlobB64,
    data: offerAllData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const offerAllSignView = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === offerAllSignId ? view : null;
  }, 'offer-all signature approval');
  assert.equal(offerAllSignView.hostFingerprint, null);
  await rpcOk({ type: 'confirm:decide', requestId: offerAllSignId, decision: 'allow-once' }, 'data/confirm/confirm.html');
  const offerAllSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === offerAllSignId,
    'offer-all signed response',
  );
  assert.equal(offerAllSigned.ok, true);
  verifyEd25519Signature(publicBlob, offerAllData, Buffer.from(offerAllSigned.signature, 'base64'));

  // Switching back to "ask" requires a fresh picker selection on that socket.
  await rpcOk({ type: 'ui:update-settings', settings: { unboundPolicy: 'ask' } });
  const afterPolicySignId = 'b7'.repeat(16);
  fireAgent('sign-request', {
    id: afterPolicySignId, connectionId: offerAllConn, host: null, keyBlob: keyBlobB64,
    data: Buffer.from('policy changed').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const afterPolicySign = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === afterPolicySignId,
    'policy-change refusal',
  );
  assert.equal(afterPolicySign.ok, false);
  assert.equal(afterPolicySign.reason, 'not-selected');

  // A client disconnect cancels an open destination prompt.
  const cancelSelectionId = 'b3'.repeat(16);
  fireAgent('list-request', { id: cancelSelectionId, connectionId: 'aa11bb2a', host: makeHostBinding().binding });
  const cancelWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${cancelSelectionId}`)),
    'cancel destination window',
  );
  fireAgent('connection-closed', { connectionId: 'aa11bb2a' });
  const cancelledIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === cancelSelectionId,
    'cancelled selection identities',
  );
  assert.deepEqual(cancelledIdentities.keys, []);
  await waitFor(() => removedWindows.includes(cancelWindow.id), 'cancel destination window closed');

  // The toolbar context menu's "Forget all key selections" clears active
  // destination grants, per-connection picker authorizations, and remembered
  // last-choice defaults.
  const menuHost = makeHostBinding();
  const menuConnSession = 'aa11bb50';
  const menuListSessionId = '5a'.repeat(16);
  fireAgent('list-request', { id: menuListSessionId, connectionId: menuConnSession, host: menuHost.binding });
  const menuSessionWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${menuListSessionId}`)),
    'context menu session picker',
  );
  await rpcOk({ type: 'select:decide', requestId: menuListSessionId, keyIds: [key.id], action: 'send-session' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === menuListSessionId, 'context menu session identities');
  await waitFor(() => removedWindows.includes(menuSessionWindow.id), 'context menu session picker closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 1);
  assert.ok(storage[DESTINATION_KEY_MEMORY_STORAGE_KEY], 'remembered selections are stored before clearing');

  const menuHostConn = makeHostBinding();
  const menuConnOnce = 'aa11bb51';
  const menuListOnceId = '5b'.repeat(16);
  fireAgent('list-request', { id: menuListOnceId, connectionId: menuConnOnce, host: menuHostConn.binding });
  const menuOnceWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${menuListOnceId}`)),
    'context menu send-once picker',
  );
  await rpcOk({ type: 'select:decide', requestId: menuListOnceId, keyIds: [key.id], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === menuListOnceId, 'context menu send-once identities');
  await waitFor(() => removedWindows.includes(menuOnceWindow.id), 'context menu send-once picker closed');
  const menuSignBeforeId = '5d'.repeat(16);
  fireAgent('sign-request', {
    id: menuSignBeforeId, connectionId: menuConnOnce, host: menuHostConn.binding, keyBlob: keyBlobB64,
    data: Buffer.from('authorized before menu clear').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const menuSignedBefore = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === menuSignBeforeId,
    'signed before menu clear',
  );
  assert.equal(menuSignedBefore.ok, true);

  onContextMenuClickedEvent.fire({ menuItemId: 'forget-key-selections' }, {});
  await waitFor(async () => {
    const current = await rpcOk<any>({ type: 'ui:get-state' });
    return current.destinationSelections.length === 0 && storage[DESTINATION_KEY_MEMORY_STORAGE_KEY] === undefined;
  }, 'context menu clears key selections');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0);
  assert.equal(storage[DESTINATION_KEY_MEMORY_STORAGE_KEY], undefined, 'context menu clears remembered selections');

  const menuSignAfterId = '5e'.repeat(16);
  fireAgent('sign-request', {
    id: menuSignAfterId, connectionId: menuConnOnce, host: menuHostConn.binding, keyBlob: keyBlobB64,
    data: Buffer.from('authorization cleared').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const menuSignAfter = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === menuSignAfterId,
    'refused after menu clear',
  );
  assert.equal(menuSignAfter.ok, false);
  assert.equal(menuSignAfter.reason, 'not-selected');

  const menuConnAfter = 'aa11bb52';
  const menuListAfterId = '5c'.repeat(16);
  fireAgent('list-request', { id: menuListAfterId, connectionId: menuConnAfter, host: menuHost.binding });
  const menuAfterWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${menuListAfterId}`)),
    'picker after menu clear',
  );
  const menuAfterView = await rpcOk<any>({ type: 'select:get-state', requestId: menuListAfterId }, 'data/select/select.html');
  assert.deepEqual(menuAfterView.selectedIds, [], 'forgetting key selections clears remembered defaults too');
  await rpcOk({ type: 'select:decide', requestId: menuListAfterId, keyIds: [], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === menuListAfterId, 'denied after menu clear');
  await waitFor(() => removedWindows.includes(menuAfterWindow.id), 'picker after menu clear closed');

  // A session selection is cleared when the vault locks.
  const lockSelHost = makeHostBinding();
  const lockSelListId = 'b8'.repeat(16);
  fireAgent('list-request', { id: lockSelListId, connectionId: 'aa11bb2f', host: lockSelHost.binding });
  await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${lockSelListId}`)),
    'lock selection picker',
  );
  await rpcOk({ type: 'select:decide', requestId: lockSelListId, keyIds: [key.id], action: 'send-session' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === lockSelListId, 'lock selection identities');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 1);
  await rpcOk({ type: 'vault:lock' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0, 'locking clears destination selections');
  await rpcOk({ type: 'vault:unlock', password: PASSWORD });

  // Locking clears destination grants but not the remembered last choice.
  const lockMemoryListId = 'b9'.repeat(16);
  fireAgent('list-request', { id: lockMemoryListId, connectionId: 'aa11bb31', host: lockSelHost.binding });
  const lockMemoryWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${lockMemoryListId}`)),
    'picker after lock for remembered keys',
  );
  const lockMemoryView = await rpcOk<any>({ type: 'select:get-state', requestId: lockMemoryListId }, 'data/select/select.html');
  assert.deepEqual(lockMemoryView.selectedIds, [key.id], 'the remembered keys survive lock and unlock');
  await rpcOk({ type: 'select:decide', requestId: lockMemoryListId, keyIds: [], action: 'send-once' }, 'data/select/select.html');
  await waitForAgentMessage((m) => m.type === 'identities' && m.id === lockMemoryListId, 'denied after lock');
  await waitFor(() => removedWindows.includes(lockMemoryWindow.id), 'picker after lock closed');

  await rpcOk({ type: 'key:delete', id: key.id });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keys.length, 0);
  const emptyListId = 'c7'.repeat(16);
  fireAgent('list-request', { id: emptyListId, connectionId: 'aa11bb30', host: null });
  const emptyList = await waitForAgentMessage((message) => message.type === 'identities' && message.id === emptyListId, 'post-delete identities');
  assert.deepEqual(emptyList.keys, []);
  assert.ok(!JSON.stringify(storage.vault).includes(keyBlobB64));

  // Passphrase-protected generated keys: optional key passphrase, never stored,
  // locked on vault lock, unlockable in a dialog, and enforced at sign time.
  const keyPassphrase = 'second key passphrase';
  await rpcOk({ type: 'key:generate', name: 'Protected key', keyType: 'ed25519', passphrase: keyPassphrase });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keys.length, 1);
  const protectedKey = state.keys[0];
  assert.equal(protectedKey.name, 'Protected key');
  assert.equal(protectedKey.passphraseProtected, true);
  assert.equal('unlocked' in protectedKey, false, 'keys have no persistent unlocked state');
  assert.ok(!JSON.stringify(storage.vault).includes(keyPassphrase), 'key password must never be stored');
  const protectedPublicBlob = Buffer.from(protectedKey.publicKeyLine.trim().split(/\s+/)[1], 'base64');
  const protectedKeyBlobB64 = protectedPublicBlob.toString('base64');

  // Password-protected keys copy as encrypted OpenSSH text without needing the
  // key password; the exported copy still requires that password to use.
  const protectedExportAuth = await rpcOk<any>({
    type: 'key:authorize-export',
    id: protectedKey.id,
    masterPassword: PASSWORD,
  });
  assert.equal(protectedExportAuth.encrypted, true);
  const protectedExport = await rpcOk<any>({ type: 'key:confirm-export', token: protectedExportAuth.token });
  assert.equal(protectedExport.encrypted, true);
  const protectedInspected = inspectOpenSshPrivateKey(protectedExport.keyText);
  assert.equal(protectedInspected.encrypted, true);
  assert.equal(Buffer.from(protectedInspected.publicBlob).toString('base64'), protectedKeyBlobB64);
  const protectedRoundTrip = await parseOpenSshPrivateKey(protectedExport.keyText, keyPassphrase);
  assert.equal(protectedRoundTrip.comment, 'Protected key');
  assert.equal(Buffer.from(protectedRoundTrip.publicBlob).toString('base64'), protectedKeyBlobB64);

  // Vault lock and unlock do not change key state: it is always protected and
  // the password is only needed at signing time.
  await rpcOk({ type: 'vault:lock' });
  await rpcOk({ type: 'vault:unlock', password: PASSWORD });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keys.length, 1);
  assert.equal(state.keys[0].passphraseProtected, true);
  assert.equal('unlocked' in state.keys[0], false);

  // Protected keys are still offered normally; only signing requires the password.
  const protectedConn = 'aa11bb32';
  const protectedListId = 'ca'.repeat(16);
  fireAgent('list-request', { id: protectedListId, connectionId: protectedConn, host: null });
  const protectedWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${protectedListId}`)),
    'protected key picker',
  );
  const protectedView = await rpcOk<any>({ type: 'select:get-state', requestId: protectedListId }, 'data/select/select.html');
  assert.equal(protectedView.candidates.length, 1);
  assert.equal(protectedView.candidates[0].id, protectedKey.id);
  assert.equal(protectedView.candidates[0].passphraseProtected, true);
  assert.equal(protectedView.selectionTimedMinutes, 240);
  // Key selection never asks for or checks the key password.
  await rpcOk({
    type: 'select:decide',
    requestId: protectedListId,
    keyIds: [protectedKey.id],
    action: 'send-once',
  }, 'data/select/select.html');
  const protectedIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === protectedListId,
    'protected key identities',
  );
  assert.deepEqual(protectedIdentities.keys, [{ blob: protectedKeyBlobB64, comment: 'Protected key' }]);
  await waitFor(() => removedWindows.includes(protectedWindow.id), 'protected key picker closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 0, 'selecting a protected key must not decrypt it');

  // Signing prompts for the password inside the confirmation dialog. Missing
  // or wrong passwords leave the request pending for retry.
  const protectedSignId = 'cb'.repeat(16);
  const protectedData = Buffer.from('protected challenge');
  fireAgent('sign-request', {
    id: protectedSignId, connectionId: protectedConn, host: null, keyBlob: protectedKeyBlobB64,
    data: protectedData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedConfirm = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === protectedSignId ? view : null;
  }, 'protected signature prompt');
  assert.equal(protectedConfirm.keyId, protectedKey.id);
  assert.equal(protectedConfirm.keyName, 'Protected key');
  assert.equal(protectedConfirm.passphraseProtected, true);
  assert.equal(protectedConfirm.keyPasswordCached, false);
  assert.equal(protectedConfirm.timedDecryptionMinutes, 60);
  assert.equal('keepassQuery' in protectedConfirm, false);

  const missingPassword = await rpcError(
    { type: 'confirm:decide', requestId: protectedSignId, decision: 'allow-session' },
    'data/confirm/confirm.html',
  );
  assert.equal(missingPassword.code, 'passphrase-required');
  const wrongPassword = await rpcError(
    { type: 'confirm:decide', requestId: protectedSignId, decision: 'allow-timed', durationMinutes: 15, keyPassword: 'wrong key password' },
    'data/confirm/confirm.html',
  );
  assert.equal(wrongPassword.code, 'wrong-passphrase');
  for (const durationMinutes of [undefined, 1, 10, 300, -15, 15.5, '15', null]) {
    const invalid = await rpcError({
      type: 'confirm:decide',
      requestId: protectedSignId,
      decision: 'allow-timed',
      keyPassword: keyPassphrase,
      ...(durationMinutes !== undefined ? { durationMinutes } : {}),
    }, 'data/confirm/confirm.html');
    assert.equal(invalid.code, 'invalid-duration', `decryption duration ${String(durationMinutes)} must be rejected`);
  }
  await sleep(30);
  assert.ok(
    !publishedAgentData().some((m) => m.type === 'sign-response' && m.id === protectedSignId),
    'no signature before the correct key password',
  );
  const stillPending = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
  assert.equal(stillPending.requestId, protectedSignId);
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 0, 'wrong or missing passwords must not keep the key decrypted');

  // Decrypt once signs now and does not cache the decrypted key.
  await rpcOk(
    { type: 'confirm:decide', requestId: protectedSignId, decision: 'allow-once', keyPassword: keyPassphrase },
    'data/confirm/confirm.html',
  );
  const protectedSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedSignId,
    'protected signed response',
  );
  assert.equal(protectedSigned.ok, true);
  verifyEd25519Signature(protectedPublicBlob, protectedData, Buffer.from(protectedSigned.signature, 'base64'));
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 0);
  assert.equal('unlocked' in state.keys[0], false);

  // The next use still asks for the password because allow-once cached nothing.
  const protectedSign2Id = 'cd'.repeat(16);
  const protectedData2 = Buffer.from('protected challenge two');
  fireAgent('sign-request', {
    id: protectedSign2Id, connectionId: protectedConn, host: null, keyBlob: protectedKeyBlobB64,
    data: protectedData2.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedConfirm2 = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === protectedSign2Id ? view : null;
  }, 'second protected signature prompt');
  assert.equal(protectedConfirm2.passphraseProtected, true);
  assert.equal(protectedConfirm2.keyPasswordCached, false);

  // Choosing "decrypt for session" caches the decrypted key.
  await rpcOk(
    { type: 'confirm:decide', requestId: protectedSign2Id, decision: 'allow-session', keyPassword: keyPassphrase },
    'data/confirm/confirm.html',
  );
  const protectedSigned2 = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedSign2Id,
    'protected session decrypted response',
  );
  assert.equal(protectedSigned2.ok, true);
  verifyEd25519Signature(protectedPublicBlob, protectedData2, Buffer.from(protectedSigned2.signature, 'base64'));
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 1);
  assert.equal(state.decryptedKeys[0].keyId, protectedKey.id);
  assert.equal(state.decryptedKeys[0].keyName, 'Protected key');
  assert.equal(state.decryptedKeys[0].expiresAt, null);
  assert.equal('unlocked' in state.keys[0], false);

  // Because the picker explicitly authorized this connection and the key is
  // now decrypted, the next signature signs without a confirmation window.
  const windowsBeforeCachedSign = signConfirmWindows().length;
  const protectedSign3Id = 'ce'.repeat(16);
  const protectedData3 = Buffer.from('protected challenge three');
  fireAgent('sign-request', {
    id: protectedSign3Id, connectionId: protectedConn, host: null, keyBlob: protectedKeyBlobB64,
    data: protectedData3.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedSigned3 = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedSign3Id,
    'cached decryption signed response',
  );
  assert.equal(protectedSigned3.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeCachedSign, 'decrypted key in an authorized connection signs without a confirmation window');
  verifyEd25519Signature(protectedPublicBlob, protectedData3, Buffer.from(protectedSigned3.signature, 'base64'));

  // Forgetting decrypted keys clears the cache without touching selection:
  // the password prompt returns.
  await rpcOk({ type: 'ui:revoke-decrypted-keys' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 0);
  const protectedSign4Id = 'cf'.repeat(16);
  const protectedData4 = Buffer.from('protected challenge four');
  fireAgent('sign-request', {
    id: protectedSign4Id, connectionId: protectedConn, host: null, keyBlob: protectedKeyBlobB64,
    data: protectedData4.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedConfirm4 = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === protectedSign4Id ? view : null;
  }, 'protected password prompt after revoke');
  assert.equal(protectedConfirm4.passphraseProtected, true);
  assert.equal(protectedConfirm4.keyPasswordCached, false);

  // A timed decryption caches the key for its own separate duration, then
  // expiry clears it.
  await rpcOk(
    { type: 'confirm:decide', requestId: protectedSign4Id, decision: 'allow-timed', durationMinutes: 5, keyPassword: keyPassphrase },
    'data/confirm/confirm.html',
  );
  const protectedSigned4 = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedSign4Id,
    'protected timed decrypted response',
  );
  assert.equal(protectedSigned4.ok, true);
  verifyEd25519Signature(protectedPublicBlob, protectedData4, Buffer.from(protectedSigned4.signature, 'base64'));
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 1);
  assert.equal(state.decryptedKeys[0].expiresAt, state.decryptedKeys[0].decryptedAt + 5 * 60_000);
  assert.equal(activeGrantTimers().length, 1);
  assert.equal(activeGrantTimers()[0].delay, 5 * 60_000);

  const protectedSign5Id = 'd0'.repeat(16);
  const protectedData5 = Buffer.from('protected timed covered');
  const windowsBeforeTimedCachedSign = signConfirmWindows().length;
  fireAgent('sign-request', {
    id: protectedSign5Id, connectionId: protectedConn, host: null, keyBlob: protectedKeyBlobB64,
    data: protectedData5.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedSigned5 = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedSign5Id,
    'protected timed decrypted signed response',
  );
  assert.equal(protectedSigned5.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeTimedCachedSign, 'timed decrypted key in an authorized connection signs without a confirmation window');
  verifyEd25519Signature(protectedPublicBlob, protectedData5, Buffer.from(protectedSigned5.signature, 'base64'));

  // A timer callback removes the decrypted key and rejects further cached use.
  monotonicOffsetMs += 5 * 60_000;
  activeGrantTimers()[0].run();
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 0, 'timer expiry must forget the decrypted key');
  assert.equal(activeGrantTimers().length, 0, 'fired decryption timer must not remain active');

  const protectedSign6Id = 'd1'.repeat(16);
  fireAgent('sign-request', {
    id: protectedSign6Id, connectionId: protectedConn, host: null, keyBlob: protectedKeyBlobB64,
    data: Buffer.from('protected after timed expiry').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedConfirm6 = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === protectedSign6Id ? view : null;
  }, 'protected password prompt after timed expiry');
  assert.equal(protectedConfirm6.passphraseProtected, true);
  assert.equal(protectedConfirm6.keyPasswordCached, false);
  await rpcOk({ type: 'confirm:decide', requestId: protectedSign6Id, decision: 'reject' }, 'data/confirm/confirm.html');
  await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedSign6Id,
    'protected expired request rejection',
  );

  // The toolbar context menu also forgets decrypted keys without affecting
  // destination key selection.
  const cacheAgainId = 'd2'.repeat(16);
  fireAgent('sign-request', {
    id: cacheAgainId, connectionId: protectedConn, host: null, keyBlob: protectedKeyBlobB64,
    data: Buffer.from('decrypt again for context menu').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  await waitFor(async () => (await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html'))?.requestId === cacheAgainId, 'context menu cache prompt');
  await rpcOk({ type: 'confirm:decide', requestId: cacheAgainId, decision: 'allow-session', keyPassword: keyPassphrase }, 'data/confirm/confirm.html');
  await waitForAgentMessage((m) => m.type === 'sign-response' && m.id === cacheAgainId, 'context menu cache signed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 1);
  onContextMenuClickedEvent.fire({ menuItemId: 'forget-key-selections' }, {});
  await sleep(20);
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 1, 'forgetting key selections must not clear decrypted keys');
  onContextMenuClickedEvent.fire({ menuItemId: 'clear-decrypted-keys' }, {});
  await waitFor(async () => (await rpcOk<any>({ type: 'ui:get-state' })).decryptedKeys.length === 0, 'context menu clears decrypted keys');

  // A verified destination session selection for a protected key is saved
  // without any password. Decryption stays a separate, per-signing choice.
  const protectedHost = makeHostBinding();
  const protectedHostConn1 = 'ee11aa21';
  const protectedHostListId1 = '8b'.repeat(16);
  fireAgent('list-request', { id: protectedHostListId1, connectionId: protectedHostConn1, host: protectedHost.binding });
  const protectedHostWindow = await waitFor(
    () => createdWindows.find((w) => w.url.includes(`data/select/select.html?request=${protectedHostListId1}`)),
    'protected destination selection picker',
  );
  await rpcOk({
    type: 'select:decide',
    requestId: protectedHostListId1,
    keyIds: [protectedKey.id],
    action: 'send-session',
  }, 'data/select/select.html');
  const protectedHostIdentities = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === protectedHostListId1,
    'protected destination selection identities',
  );
  assert.deepEqual(protectedHostIdentities.keys, [{ blob: protectedKeyBlobB64, comment: 'Protected key' }]);
  await waitFor(() => removedWindows.includes(protectedHostWindow.id), 'protected destination selection picker closed');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 1);
  assert.equal(state.destinationSelections[0].fingerprint, protectedHost.fingerprint);
  assert.equal(state.decryptedKeys.length, 0, 'destination selection must not decrypt the protected key');

  const protectedHostConn2 = 'ee11aa22';
  const protectedHostListId2 = '8c'.repeat(16);
  const windowsBeforeProtectedQuiet = createdWindows.length;
  fireAgent('list-request', { id: protectedHostListId2, connectionId: protectedHostConn2, host: protectedHost.binding });
  const protectedHostIdentities2 = await waitForAgentMessage(
    (m) => m.type === 'identities' && m.id === protectedHostListId2,
    'protected destination quiet identities',
  );
  assert.deepEqual(protectedHostIdentities2.keys, [{ blob: protectedKeyBlobB64, comment: 'Protected key' }]);
  assert.equal(createdWindows.length, windowsBeforeProtectedQuiet, 'session selection skips the picker for a protected key too');

  const protectedHostSignId = '8e'.repeat(16);
  const protectedHostData = Buffer.from('protected destination separate decryption');
  fireAgent('sign-request', {
    id: protectedHostSignId, connectionId: protectedHostConn2, host: protectedHost.binding, keyBlob: protectedKeyBlobB64,
    data: protectedHostData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedHostConfirm = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === protectedHostSignId ? view : null;
  }, 'protected destination signing prompt');
  assert.equal(protectedHostConfirm.keyPasswordCached, false, 'selection did not decrypt the key');
  await rpcOk(
    { type: 'confirm:decide', requestId: protectedHostSignId, decision: 'allow-session', keyPassword: keyPassphrase },
    'data/confirm/confirm.html',
  );
  const protectedHostSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedHostSignId,
    'protected destination signed response',
  );
  assert.equal(protectedHostSigned.ok, true);
  verifyEd25519Signature(protectedPublicBlob, protectedHostData, Buffer.from(protectedHostSigned.signature, 'base64'));
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 1);
  assert.equal(state.destinationSelections.length, 1);

  // Once decrypted, the active destination selection signs without a prompt.
  const protectedHostAutoId = 'e5'.repeat(16);
  const protectedHostAutoData = Buffer.from('protected destination cached auto sign');
  const windowsBeforeProtectedHostAuto = signConfirmWindows().length;
  fireAgent('sign-request', {
    id: protectedHostAutoId, connectionId: protectedHostConn2, host: protectedHost.binding, keyBlob: protectedKeyBlobB64,
    data: protectedHostAutoData.toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedHostAutoSigned = await waitForAgentMessage(
    (m) => m.type === 'sign-response' && m.id === protectedHostAutoId,
    'protected destination cached auto signed response',
  );
  assert.equal(protectedHostAutoSigned.ok, true);
  assert.equal(signConfirmWindows().length, windowsBeforeProtectedHostAuto, 'decrypted key in an active destination selection signs without a confirmation window');
  verifyEd25519Signature(protectedPublicBlob, protectedHostAutoData, Buffer.from(protectedHostAutoSigned.signature, 'base64'));

  // Forgetting decrypted keys leaves the destination selection in place.
  await rpcOk({ type: 'ui:revoke-decrypted-keys' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.decryptedKeys.length, 0);
  assert.equal(state.destinationSelections.length, 1);

  // The destination selection alone cannot sign a protected key that is no
  // longer decrypted: the password prompt returns.
  const protectedHostAgainId = 'e6'.repeat(16);
  fireAgent('sign-request', {
    id: protectedHostAgainId, connectionId: protectedHostConn2, host: protectedHost.binding, keyBlob: protectedKeyBlobB64,
    data: Buffer.from('protected destination needs password again').toString('base64'), flags: 0, expiresAt: Date.now() + 60_000,
  });
  const protectedHostAgainConfirm = await waitFor(async () => {
    const view = await rpcOk<any>({ type: 'confirm:get-state' }, 'data/confirm/confirm.html');
    return view && view.requestId === protectedHostAgainId ? view : null;
  }, 'protected destination password prompt after revoke');
  assert.equal(protectedHostAgainConfirm.passphraseProtected, true);
  assert.equal(protectedHostAgainConfirm.keyPasswordCached, false);
  await rpcOk({ type: 'confirm:decide', requestId: protectedHostAgainId, decision: 'reject' }, 'data/confirm/confirm.html');
  await waitForAgentMessage((m) => m.type === 'sign-response' && m.id === protectedHostAgainId, 'rejected protected destination after revoke');

  await rpcOk({ type: 'ui:remove-destination-selection', fingerprint: protectedHost.fingerprint }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.destinationSelections.length, 0);

  const windowsAfterProtectedGrants = signConfirmWindows().length;

  // Encrypted imported keys are stored without asking for their passphrase at
  // import. They remain password-protected and use the same signing unlock path.
  const encryptedFixture = readFileSync(
    new URL('./fixtures/id_ed25519_encrypted', import.meta.url),
    'utf8',
  );
  await rpcOk({ type: 'key:import', name: 'Imported protected', fileText: encryptedFixture });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keys.length, 2);
  const importedProtected = state.keys.find((item: any) => item.name === 'Imported protected');
  assert.ok(importedProtected, 'imported encrypted key must be listed');
  assert.equal(importedProtected.passphraseProtected, true);
  assert.equal(importedProtected.fingerprint, 'SHA256:kUXZvEthYWb+JHm4n2m7GsgjMiEjZrGez+Flqg+k2j8');
  const duplicateImport = await rpcError(
    { type: 'key:import', name: 'Duplicate', fileText: encryptedFixture },
  );
  assert.equal(duplicateImport.code, 'duplicate-key');
  const importedExportAuth = await rpcOk<any>({
    type: 'key:authorize-export',
    id: importedProtected.id,
    masterPassword: PASSWORD,
  });
  assert.equal(importedExportAuth.encrypted, true);
  const importedExport = await rpcOk<any>({ type: 'key:confirm-export', token: importedExportAuth.token });
  assert.equal(importedExport.encrypted, true);
  const importedExportInspected = inspectOpenSshPrivateKey(importedExport.keyText);
  assert.equal(importedExportInspected.encrypted, true);
  assert.equal(importedExportInspected.keyText, inspectOpenSshPrivateKey(encryptedFixture).keyText);

  // Clearing the custom ID returns to the detected browser default.
  await rpcOk({ type: 'ui:update-keepass-settings', extensionId: null }, 'data/options/options.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.deepEqual(state.keepassHelper, {
    defaultId: KEEPASS_HELPER_EXTENSION_IDS.chrome,
    customId: null,
    effectiveId: KEEPASS_HELPER_EXTENSION_IDS.chrome,
  });

  // Changing the master password is side-panel-only and requires a locked vault.
  const newPassword = 'vault888';
  const vaultBeforeChange = structuredClone(storage.vault);
  let changeError = await rpcError({
    type: 'vault:change-password',
    currentPassword: PASSWORD,
    newPassword,
  });
  assert.equal(changeError.code, 'vault-unlocked');
  assert.deepEqual(storage.vault, vaultBeforeChange);
  await rpcOk({ type: 'vault:lock' });
  for (const page of ['data/options/options.html', 'data/confirm/confirm.html', 'data/select/select.html']) {
    assert.equal(
      await sendRpc({ type: 'vault:change-password', currentPassword: PASSWORD, newPassword }, page),
      undefined,
      `master-password changes must be ignored from ${page}`,
    );
  }

  changeError = await rpcError({
    type: 'vault:change-password',
    currentPassword: 'not the current password',
    newPassword,
  });
  assert.equal(changeError.code, 'invalid-password');
  assert.deepEqual(storage.vault, vaultBeforeChange);
  changeError = await rpcError({
    type: 'vault:change-password',
    currentPassword: PASSWORD,
    newPassword: '1234567',
  });
  assert.equal(changeError.code, 'weak-password');
  assert.deepEqual(storage.vault, vaultBeforeChange);

  await rpcOk({ type: 'vault:change-password', currentPassword: PASSWORD, newPassword });
  const vaultAfterChange = storage.vault;
  assert.notEqual(vaultAfterChange.kdf.salt, vaultBeforeChange.kdf.salt);
  assert.notEqual(vaultAfterChange.keyCheck, vaultBeforeChange.keyCheck);
  assert.equal(vaultAfterChange.keys.length, 2);
  for (let index = 0; index < vaultBeforeChange.keys.length; index += 1) {
    assert.notEqual(vaultAfterChange.keys[index].sealedPrivateKey.iv, vaultBeforeChange.keys[index].sealedPrivateKey.iv);
    assert.notEqual(
      vaultAfterChange.keys[index].sealedPrivateKey.ciphertext,
      vaultBeforeChange.keys[index].sealedPrivateKey.ciphertext,
    );
  }
  assert.deepEqual(vaultAfterChange.hostMappings, vaultBeforeChange.hostMappings);
  assert.deepEqual(vaultAfterChange.settings, vaultBeforeChange.settings);
  assert.ok(!JSON.stringify(vaultAfterChange).includes(newPassword));

  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'locked', 'changing the password must not unlock the vault');
  assert.equal(state.decryptedKeys.length, 0);
  const changedVaultSnapshot = structuredClone(storage.vault);
  changeError = await rpcError({ type: 'vault:unlock', password: PASSWORD });
  assert.equal(changeError.code, 'invalid-password', 'the old master password must stop working');
  assert.deepEqual(storage.vault, changedVaultSnapshot);

  await rpcOk({ type: 'vault:unlock', password: newPassword });
  const changedExportAuth = await rpcOk<any>({
    type: 'key:authorize-export',
    id: importedProtected.id,
    masterPassword: newPassword,
  });
  const changedExport = await rpcOk<any>({ type: 'key:confirm-export', token: changedExportAuth.token });
  assert.equal(changedExport.encrypted, true);
  assert.equal(changedExport.keyText, importedExport.keyText);
  await rpcOk({ type: 'key:generate', name: 'After password change', keyType: 'ed25519' });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.keys.length, 3, 'new keys must be sealed under the new master key');
  await rpcOk({ type: 'vault:lock' });
  await rpcOk({ type: 'vault:unlock', password: newPassword });

  // Leave no auto-lock timer behind at the end of the mock run.
  await rpcOk({ type: 'vault:lock' });

  // A locked format 1 vault is upgraded and rekeyed in the same change flow.
  const legacyPassword = 'legacy vault password';
  const legacyNewPassword = 'legacy88';
  const legacyKdf = {
    algorithm: 'argon2id' as const,
    salt: toBase64(randomBytes(16)),
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
    hashLength: 32,
  };
  const legacyKeyMaterial = await argon2id({
    password: legacyPassword,
    salt: fromBase64(legacyKdf.salt),
    iterations: legacyKdf.iterations,
    parallelism: legacyKdf.parallelism,
    memorySize: legacyKdf.memoryKiB,
    hashLength: legacyKdf.hashLength,
    outputType: 'binary',
  });
  const legacyMasterKey = await crypto.subtle.importKey(
    'raw',
    asBufferSource(legacyKeyMaterial),
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  );
  const inspectedEncrypted = inspectOpenSshPrivateKey(encryptedFixture);
  const legacyKeyRecord = {
    id: importedProtected.id,
    name: importedProtected.name,
    algorithm: inspectedEncrypted.algorithm,
    publicBlob: toBase64(inspectedEncrypted.publicBlob),
    fingerprint: importedProtected.fingerprint,
    encryptedOpenSsh: inspectedEncrypted.keyText,
    createdAt: Date.now(),
  };
  const legacyHostMappings = [{
    fingerprint: 'SHA256:legacy-host',
    keyType: 'ssh-ed25519',
    label: 'Legacy server',
    keyIds: [legacyKeyRecord.id],
  }];
  const legacySettings = {
    alwaysConfirmSelection: false,
    allowForwarding: true,
    unboundPolicy: 'offer-all',
    timedGrantMinutes: 15,
  };
  const legacyIv = randomBytes(12);
  const legacyAad = utf8Encode(
    `chrome-ssh-agent:vault:v1|${legacyKdf.algorithm}|${legacyKdf.salt}|` +
    `${legacyKdf.memoryKiB}|${legacyKdf.iterations}|${legacyKdf.parallelism}|` +
    `${legacyKdf.hashLength}|${toBase64(legacyIv)}`,
  );
  const legacyCiphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: asBufferSource(legacyIv),
      additionalData: asBufferSource(legacyAad),
      tagLength: 128,
    },
    legacyMasterKey,
    asBufferSource(utf8Encode(JSON.stringify({
      version: 1,
      keys: [legacyKeyRecord],
      hostMappings: legacyHostMappings,
      settings: legacySettings,
    }))),
  );
  storage.vault = {
    format: 1,
    kdf: legacyKdf,
    cipher: {
      algorithm: 'aes-256-gcm',
      iv: toBase64(legacyIv),
      ciphertext: toBase64(new Uint8Array(legacyCiphertext)),
    },
  };
  const legacySnapshot = structuredClone(storage.vault);
  changeError = await rpcError({
    type: 'vault:change-password',
    currentPassword: legacyPassword,
    newPassword: 'short12',
  });
  assert.equal(changeError.code, 'weak-password');
  assert.deepEqual(storage.vault, legacySnapshot, 'invalid legacy changes must not migrate the record');
  await rpcOk({
    type: 'vault:change-password',
    currentPassword: legacyPassword,
    newPassword: legacyNewPassword,
  });
  const upgraded = storage.vault;
  assert.equal(upgraded.format, 3);
  assert.equal(upgraded.keys.length, 1);
  assert.equal(upgraded.keys[0].privateKeyFormat, 'openssh-encrypted');
  assert.deepEqual(upgraded.hostMappings, legacyHostMappings);
  assert.deepEqual(upgraded.settings, {
    alwaysConfirmSelection: false,
    allowForwarding: true,
    unboundPolicy: 'offer-all',
    selectionTimedMinutes: 15,
    decryptionTimedMinutes: 15,
  });
  changeError = await rpcError({ type: 'vault:unlock', password: legacyPassword });
  assert.equal(changeError.code, 'invalid-password');
  await rpcOk({ type: 'vault:unlock', password: legacyNewPassword });
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'unlocked');
  assert.equal(state.keys.length, 1);
  await rpcOk({ type: 'vault:lock' });

  // A locked format 2 vault migrates to format 3 and persists the new labels.
  const v2Password = 'format two password';
  const v2Kdf = {
    algorithm: 'argon2id' as const,
    salt: toBase64(randomBytes(16)),
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
    hashLength: 32,
  };
  const v2KeyMaterial = await argon2id({
    password: v2Password,
    salt: fromBase64(v2Kdf.salt),
    iterations: v2Kdf.iterations,
    parallelism: v2Kdf.parallelism,
    memorySize: v2Kdf.memoryKiB,
    hashLength: v2Kdf.hashLength,
    outputType: 'binary',
  });
  const v2KeyCheckInput = concatBytes(utf8Encode('chrome-ssh-agent:key-check:v2|'), v2KeyMaterial);
  const v2KeyCheck = toBase64(new Uint8Array(
    await crypto.subtle.digest('SHA-256', asBufferSource(v2KeyCheckInput)),
  ));
  v2KeyMaterial.fill(0);
  storage.vault = {
    format: 2,
    kdf: v2Kdf,
    keyCheck: v2KeyCheck,
    keys: [],
    hostMappings: [],
    settings: {
      alwaysConfirmSelection: true,
      allowForwarding: false,
      unboundPolicy: 'ask',
    },
  };
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'locked');
  await rpcOk({ type: 'vault:unlock', password: v2Password });
  assert.equal(storage.vault.format, 3);
  assert.notEqual(storage.vault.keyCheck, v2KeyCheck);
  assert.equal(storage.vault.kdf.salt, v2Kdf.salt);
  await rpcOk({ type: 'vault:lock' });

  // --- encrypted full backup/restore -------------------------------------
  // Only the options page may call backup RPCs.
  const deniedBackup = await sendRpc({
    type: 'backup:export',
    masterPassword: v2Password,
  }, 'data/sidepanel/sidepanel.html');
  assert.equal(deniedBackup, undefined, 'backup export must be ignored outside the options page');
  const deniedImport = await sendRpc({
    type: 'backup:import',
    password: v2Password,
    fileText: '{}',
  }, 'data/sidepanel/sidepanel.html');
  assert.equal(deniedImport, undefined, 'backup import must be ignored outside the options page');

  // Prepare a recognizable state, then export it.
  await rpcOk(
    { type: 'ui:update-keepass-settings', extensionId: KEEPASS_HELPER_EXTENSION_IDS.edge },
    'data/options/options.html',
  );
  const exportedSettings = {
    alwaysConfirmSelection: false,
    allowForwarding: true,
    unboundPolicy: 'offer-all' as const,
    selectionTimedMinutes: 60 as const,
    decryptionTimedMinutes: 15 as const,
  };
  await rpcOk(
    { type: 'ui:update-settings', settings: exportedSettings },
    'data/options/options.html',
  );
  const exportSnapshot = {
    vault: structuredClone(storage.vault),
    preferences: structuredClone(storage[APP_PREFERENCES_STORAGE_KEY]),
  };

  const badExportPassword = await rpcError({
    type: 'backup:export',
    masterPassword: 'wrong password entirely',
  }, 'data/options/options.html');
  assert.equal(badExportPassword.code, 'invalid-password');
  assert.deepEqual(storage.vault, exportSnapshot.vault, 'failed export must not modify the vault');

  const backupExport = await rpcOk<any>({
    type: 'backup:export',
    masterPassword: v2Password,
  }, 'data/options/options.html');
  assert.match(backupExport.filename, /^libre-ssh-agent-backup-\d{4}-\d{2}-\d{2}\.json$/);
  assert.ok(backupExport.content.length > 100);
  assert.equal(backupExport.content.includes(KEEPASS_HELPER_EXTENSION_IDS.edge), false);
  assert.equal(backupExport.content.includes(v2Password), false);
  assert.deepEqual(storage.vault, exportSnapshot.vault, 'export must not modify the vault');
  assert.deepEqual(storage[APP_PREFERENCES_STORAGE_KEY], exportSnapshot.preferences);

  // Change every section of local data and unlock the vault. A failed restore
  // must leave all of it, including the active session, untouched.
  await rpcOk(
    { type: 'ui:update-keepass-settings', extensionId: KEEPASS_HELPER_EXTENSION_IDS.chrome },
    'data/options/options.html',
  );
  await rpcOk(
    {
      type: 'ui:update-settings',
      settings: { alwaysConfirmSelection: true, allowForwarding: false, unboundPolicy: 'none' },
    },
    'data/options/options.html',
  );
  await rpcOk({ type: 'vault:unlock', password: v2Password }, 'data/sidepanel/sidepanel.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'unlocked');
  const changedSnapshot = {
    vault: structuredClone(storage.vault),
    preferences: structuredClone(storage[APP_PREFERENCES_STORAGE_KEY]),
  };

  const badBackupPassword = await rpcError({
    type: 'backup:import',
    password: 'wrong password entirely',
    fileText: backupExport.content,
  }, 'data/options/options.html');
  assert.equal(badBackupPassword.code, 'wrong-password-or-corrupt');
  const malformedBackup = await rpcError({
    type: 'backup:import',
    password: v2Password,
    fileText: 'not a backup',
  }, 'data/options/options.html');
  assert.equal(malformedBackup.code, 'invalid-backup');
  assert.deepEqual(storage.vault, changedSnapshot.vault, 'failed restore must not modify the vault');
  assert.deepEqual(storage[APP_PREFERENCES_STORAGE_KEY], changedSnapshot.preferences);
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'unlocked', 'failed restore must not lock the vault');

  // A successful restore replaces everything, locks the active session, and
  // broadcasts the state change so open extension pages refresh. Legacy saved
  // queries are cleared instead of restored.
  storage.keepassQueries = { version: 1, master: 'Legacy query', keys: {} };
  const broadcastsBeforeRestore = broadcasts.length;
  await rpcOk({
    type: 'backup:import',
    password: v2Password,
    fileText: backupExport.content,
  }, 'data/options/options.html');
  assert.ok(
    broadcasts.slice(broadcastsBeforeRestore).some((message) => message.type === 'agent:state-changed'),
    'restore must broadcast a state change',
  );
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'locked', 'restore must lock an active vault session');
  assert.deepEqual(state.settings, exportedSettings);
  assert.equal(state.keepassHelper.customId, KEEPASS_HELPER_EXTENSION_IDS.edge);
  assert.equal('keepassMasterQuery' in state, false);
  assert.deepEqual(storage.vault, exportSnapshot.vault);
  assert.deepEqual(storage[APP_PREFERENCES_STORAGE_KEY], exportSnapshot.preferences);
  assert.equal(storage.keepassQueries, undefined, 'legacy query storage is removed on import');

  // The restored vault remains usable with its original master password.
  await rpcOk({ type: 'vault:unlock', password: v2Password }, 'data/sidepanel/sidepanel.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'unlocked');
  await rpcOk({ type: 'vault:lock' }, 'data/sidepanel/sidepanel.html');

  const confirmWindows = signConfirmWindows();
  assert.equal(confirmWindows.length, windowsAfterProtectedGrants, 'only the intended confirmation windows were opened');

  // Auto-lock is opt-in and only the options page may change it.
  const deniedAutoLock = await sendRpc(
    { type: 'ui:update-auto-lock', enabled: true },
    'data/sidepanel/sidepanel.html',
  );
  assert.equal(deniedAutoLock, undefined, 'auto-lock settings must be ignored outside the options page');
  await rpcOk(
    { type: 'ui:update-auto-lock', enabled: true },
    'data/options/options.html',
  );
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.autoLockEnabled, true);
  assert.equal(state.vault.status, 'locked');
  assert.equal(activeAutoLockTimers().length, 0, 'a locked vault must not schedule auto-lock');

  // Saving the KeePassHelper ID must preserve the auto-lock preference.
  await rpcOk(
    { type: 'ui:update-keepass-settings', extensionId: KEEPASS_HELPER_EXTENSION_IDS.edge },
    'data/options/options.html',
  );
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.autoLockEnabled, true);
  assert.equal(storage[APP_PREFERENCES_STORAGE_KEY].autoLockEnabled, true);

  // Enabling auto-lock arms one 15-minute timer on unlock.
  await rpcOk({ type: 'vault:unlock', password: v2Password }, 'data/sidepanel/sidepanel.html');
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.vault.status, 'unlocked');
  assert.equal(activeAutoLockTimers().length, 1);

  // Disabling it cancels the timer without locking the unlocked vault.
  await rpcOk(
    { type: 'ui:update-auto-lock', enabled: false },
    'data/options/options.html',
  );
  state = await rpcOk<any>({ type: 'ui:get-state' });
  assert.equal(state.autoLockEnabled, false);
  assert.equal(state.vault.status, 'unlocked');
  assert.equal(activeAutoLockTimers().length, 0);

  // Re-enabling it while unlocked arms a new timer, and firing that timer locks.
  await rpcOk(
    { type: 'ui:update-auto-lock', enabled: true },
    'data/options/options.html',
  );
  const armedTimers = activeAutoLockTimers();
  assert.equal(armedTimers.length, 1);
  armedTimers[0].cleared = true;
  armedTimers[0].run();
  await waitFor(async () => {
    const next = await rpcOk<any>({ type: 'ui:get-state' });
    return next.vault.status === 'locked' ? next : null;
  }, 'auto-lock timer to lock the vault');
  assert.equal(activeAutoLockTimers().length, 0);
});
