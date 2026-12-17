// KeePassHelper integration: browser-specific defaults, custom extension IDs,
// automation keys, and the cross-extension credential port protocol. Fake
// ports emulate the helper's message shapes without a browser or a KeePass
// database.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildKeepassAutomationKey,
  cleanKeepassAutomationKey,
  defaultAppPreferences,
  defaultKeePassHelperId,
  detectBrowserFamily,
  KEEPASS_HELPER_EXTENSION_IDS,
  MAX_KEEPASS_AUTOMATION_KEY_LENGTH,
  normalizeCustomKeepassHelperId,
  parseAppPreferences,
  resolveKeePassHelperId,
} from '../src/shared/keepass';
import {
  isKeePassHelperAvailable,
  requestKeePassPassword,
  type KeepassConnect,
} from '../src/ui/keepass-helper';

const CHROME_ID = KEEPASS_HELPER_EXTENSION_IDS.chrome;
const EDGE_ID = KEEPASS_HELPER_EXTENSION_IDS.edge;
const FIREFOX_ID = KEEPASS_HELPER_EXTENSION_IDS.firefox;

const UA_CHROME = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36';
const UA_EDGE = `${UA_CHROME} Edg/137.0.0.0`;
const UA_FIREFOX = 'Mozilla/5.0 (X11; Linux x86_64; rv:148.0) Gecko/20100101 Firefox/148.0';
const UA_OPERA = `${UA_CHROME} OPR/120.0.0.0`;

class FakeEvent<T extends unknown[]> {
  listeners: Array<(...args: T) => void> = [];

  addListener(listener: (...args: T) => void): void {
    this.listeners.push(listener);
  }

  removeListener(listener: (...args: T) => void): void {
    this.listeners = this.listeners.filter((item) => item !== listener);
  }

  fire(...args: T): void {
    for (const listener of [...this.listeners]) listener(...args);
  }
}

class FakePort {
  onMessage = new FakeEvent<[unknown]>();
  onDisconnect = new FakeEvent<[]>();
  sent: unknown[] = [];
  disconnected = false;

  postMessage(message: unknown): void {
    if (this.disconnected) throw new Error('port disconnected');
    this.sent.push(message);
  }

  disconnect(): void {
    if (this.disconnected) return;
    this.disconnected = true;
    this.onDisconnect.fire();
  }

  // A message arriving from KeePassHelper.
  emit(message: unknown): void {
    this.onMessage.fire(message);
  }

  // The helper window closed, or the extension could not be reached.
  drop(): void {
    if (this.disconnected) return;
    this.disconnected = true;
    this.onDisconnect.fire();
  }
}

function fakeConnect(port: FakePort): { connect: KeepassConnect; ids: string[] } {
  const ids: string[] = [];
  const connect = ((id: string) => {
    ids.push(id);
    return port as unknown as chrome.runtime.Port;
  }) as KeepassConnect;
  return { connect, ids };
}

test('KeePassHelper browser defaults: Chrome, Edge, Firefox, and Opera', () => {
  assert.equal(detectBrowserFamily(UA_CHROME), 'chrome');
  assert.equal(detectBrowserFamily(UA_EDGE), 'edge');
  assert.equal(detectBrowserFamily(UA_FIREFOX), 'firefox');
  assert.equal(detectBrowserFamily(UA_OPERA), 'opera');
  assert.equal(detectBrowserFamily(''), 'chrome');

  assert.equal(defaultKeePassHelperId(UA_CHROME), CHROME_ID);
  assert.equal(defaultKeePassHelperId(UA_EDGE), EDGE_ID);
  assert.equal(defaultKeePassHelperId(UA_FIREFOX), FIREFOX_ID);
  assert.equal(defaultKeePassHelperId(UA_OPERA), null, 'Opera listing has no credential-sharing build');
  assert.equal(defaultKeePassHelperId(''), CHROME_ID);
});

test('KeePassHelper custom IDs: validate, normalize, override, and reset to default', () => {
  assert.deepEqual(normalizeCustomKeepassHelperId(null), { ok: true, value: null });
  assert.deepEqual(normalizeCustomKeepassHelperId(undefined), { ok: true, value: null });
  assert.deepEqual(normalizeCustomKeepassHelperId('   '), { ok: true, value: null });
  assert.deepEqual(normalizeCustomKeepassHelperId(`  ${EDGE_ID}  `), { ok: true, value: EDGE_ID });
  assert.deepEqual(
    normalizeCustomKeepassHelperId(`  ${EDGE_ID.toUpperCase()}  `),
    { ok: true, value: EDGE_ID },
    'Chromium IDs are case-normalized',
  );
  assert.deepEqual(normalizeCustomKeepassHelperId(FIREFOX_ID), { ok: true, value: FIREFOX_ID });
  assert.equal(normalizeCustomKeepassHelperId('not-an-id').ok, false);
  assert.equal(normalizeCustomKeepassHelperId('z'.repeat(32)).ok, false);
  assert.equal(normalizeCustomKeepassHelperId(`{${'a'.repeat(32)}}`).ok, false);
  assert.equal(normalizeCustomKeepassHelperId(42).ok, false);

  assert.equal(resolveKeePassHelperId(null, UA_CHROME), CHROME_ID);
  assert.equal(resolveKeePassHelperId(null, UA_EDGE), EDGE_ID);
  assert.equal(resolveKeePassHelperId(null, UA_OPERA), null);
  assert.equal(resolveKeePassHelperId(EDGE_ID, UA_CHROME), EDGE_ID);
  assert.equal(resolveKeePassHelperId(EDGE_ID, UA_OPERA), EDGE_ID);
  assert.equal(resolveKeePassHelperId('invalid', UA_EDGE), EDGE_ID, 'invalid stored values fall back safely');

  assert.deepEqual(parseAppPreferences(undefined), defaultAppPreferences());
  assert.deepEqual(parseAppPreferences({ keepassHelperExtensionId: `  ${EDGE_ID}  ` }), {
    version: 1,
    keepassHelperExtensionId: EDGE_ID,
    autoLockEnabled: false,
  });
  assert.deepEqual(parseAppPreferences({ keepassHelperExtensionId: 'broken' }), {
    version: 1,
    keepassHelperExtensionId: null,
    autoLockEnabled: false,
  });
});

test('KeePassHelper automation keys: stable per credential and safely bounded', () => {
  assert.equal(buildKeepassAutomationKey('master'), 'libre-ssh-agent:master');
  assert.equal(buildKeepassAutomationKey('master'), buildKeepassAutomationKey('master'));
  assert.equal(buildKeepassAutomationKey('key', 'key-a'), 'libre-ssh-agent:key:key-a');
  assert.equal(buildKeepassAutomationKey('key', 'key-a'), buildKeepassAutomationKey('key', 'key-a'));
  assert.notEqual(buildKeepassAutomationKey('master'), buildKeepassAutomationKey('key', 'key-a'));
  assert.notEqual(
    buildKeepassAutomationKey('key', 'key-a'),
    buildKeepassAutomationKey('key', 'key-b'),
    'each SSH key gets its own automation identity',
  );

  const longest = buildKeepassAutomationKey('key', 'x'.repeat(64));
  assert.ok(longest && longest.length <= MAX_KEEPASS_AUTOMATION_KEY_LENGTH);
  assert.equal(buildKeepassAutomationKey('key'), null);
  assert.equal(buildKeepassAutomationKey('key', ''), null);
  assert.equal(buildKeepassAutomationKey('key', 'bad/char'), null);
  assert.equal(buildKeepassAutomationKey('key', 'x'.repeat(65)), null);

  assert.equal(cleanKeepassAutomationKey('opaque-id'), 'opaque-id');
  assert.equal(cleanKeepassAutomationKey('x'.repeat(MAX_KEEPASS_AUTOMATION_KEY_LENGTH))?.length, MAX_KEEPASS_AUTOMATION_KEY_LENGTH);
  assert.equal(cleanKeepassAutomationKey(''), null);
  assert.equal(cleanKeepassAutomationKey('x'.repeat(MAX_KEEPASS_AUTOMATION_KEY_LENGTH + 1)), null);
  assert.equal(cleanKeepassAutomationKey(null), null);
  assert.equal(cleanKeepassAutomationKey(42), null);
});

test('KeePassHelper availability: distinguishes a live port from a missing receiver', async () => {
  const live = new FakePort();
  const liveConnect = fakeConnect(live);
  assert.equal(
    await isKeePassHelperAvailable({ extensionId: CHROME_ID, connect: liveConnect.connect, graceMs: 5 }),
    true,
  );
  assert.deepEqual(liveConnect.ids, [CHROME_ID]);
  assert.equal(live.disconnected, true, 'the probe closes its port');

  const custom = new FakePort();
  const customConnect = fakeConnect(custom);
  assert.equal(
    await isKeePassHelperAvailable({ extensionId: EDGE_ID, connect: customConnect.connect, graceMs: 5 }),
    true,
  );
  assert.deepEqual(customConnect.ids, [EDGE_ID], 'the custom ID is used instead of the default');

  const missing = new FakePort();
  const missingConnect = fakeConnect(missing);
  queueMicrotask(() => missing.drop());
  assert.equal(
    await isKeePassHelperAvailable({ extensionId: CHROME_ID, connect: missingConnect.connect, graceMs: 50 }),
    false,
  );

  const throwing: KeepassConnect = () => {
    throw new Error('no such extension');
  };
  assert.equal(
    await isKeePassHelperAvailable({ extensionId: CHROME_ID, connect: throwing, graceMs: 50 }),
    false,
  );

  const unused = new FakePort();
  const unusedConnect = fakeConnect(unused);
  assert.equal(
    await isKeePassHelperAvailable({ extensionId: null, connect: unusedConnect.connect, graceMs: 50 }),
    false,
  );
  assert.equal(unusedConnect.ids.length, 0, 'no connection is attempted without an extension ID');
});

test('KeePassHelper request: opens without a query and accepts only a streamed password', async () => {
  const port = new FakePort();
  const { connect, ids } = fakeConnect(port);
  const pending = requestKeePassPassword({
    extensionId: CHROME_ID,
    automationKey: 'libre-ssh-agent:key:key-a',
    instruction: 'Select the work key',
    connect,
  });
  assert.deepEqual(ids, [CHROME_ID]);
  assert.equal(port.sent.length, 1);
  assert.deepEqual(port.sent[0], {
    cmd: 'ask-for-credential',
    automationKey: 'libre-ssh-agent:key:key-a',
    instruction: 'Select the work key',
    stream: true,
  });
  assert.equal(Object.hasOwn(port.sent[0] as object, 'href'), false, 'no search query is sent');

  // KeePassHelper sends string fields and usernames before the password when
  // the entry has them. They must not leak into the result.
  port.emit({
    cmd: 'insert.fields',
    type: 'stringFields',
    value: [{ Key: 'KPH: otp', Value: 'SECRET' }],
  });
  port.emit({ cmd: 'insert.username', type: 'username', value: 'alice' });
  assert.equal(port.disconnected, false, 'non-password messages do not finish the request');
  port.emit({ cmd: 'insert.password', type: 'password', value: 'correct horse battery staple' });

  assert.deepEqual(await pending, {
    status: 'password',
    password: 'correct horse battery staple',
  });
  assert.equal(port.disconnected, true, 'finishing closes the helper window');

  // A late second password message cannot change the already settled result.
  port.emit({ cmd: 'insert.password', type: 'password', value: 'other' });
});

test('KeePassHelper request: omits absent or invalid automation keys', async () => {
  for (const automationKey of [undefined, null, '', 'x'.repeat(MAX_KEEPASS_AUTOMATION_KEY_LENGTH + 1)]) {
    const port = new FakePort();
    const pending = requestKeePassPassword({
      extensionId: CHROME_ID,
      automationKey,
      connect: fakeConnect(port).connect,
    });
    const sent = port.sent[0] as Record<string, unknown>;
    assert.equal(Object.hasOwn(sent, 'automationKey'), false);
    port.drop();
    assert.deepEqual(await pending, { status: 'cancelled' });
  }
});

test('KeePassHelper request: accepts the batched response sent on window close', async () => {
  const port = new FakePort();
  const { connect } = fakeConnect(port);
  const pending = requestKeePassPassword({ extensionId: FIREFOX_ID, connect });
  port.emit([
    { cmd: 'insert.fields', type: 'stringFields', value: [] },
    { cmd: 'insert.password', type: 'password', value: 'batched-password' },
    { cmd: 'insert.submit', type: 'submit' },
  ]);
  assert.deepEqual(await pending, { status: 'password', password: 'batched-password' });
  assert.equal(port.disconnected, true);
});

test('KeePassHelper request: distinguishes cancel, no password, and unavailable', async () => {
  {
    const port = new FakePort();
    const pending = requestKeePassPassword({ extensionId: CHROME_ID, connect: fakeConnect(port).connect });
    port.drop();
    assert.deepEqual(await pending, { status: 'cancelled' });
  }
  {
    const port = new FakePort();
    const pending = requestKeePassPassword({ extensionId: CHROME_ID, connect: fakeConnect(port).connect });
    port.emit({ cmd: 'insert.username', type: 'username', value: 'alice' });
    port.drop();
    assert.deepEqual(await pending, { status: 'no-password' });
  }
  {
    const port = new FakePort();
    const pending = requestKeePassPassword({ extensionId: CHROME_ID, connect: fakeConnect(port).connect });
    port.emit({ cmd: 'insert.password', type: 'password', value: '' });
    assert.deepEqual(await pending, { status: 'no-password' });
  }
  {
    const throwing: KeepassConnect = () => {
      throw new Error('not installed');
    };
    assert.deepEqual(await requestKeePassPassword({ extensionId: CHROME_ID, connect: throwing }), {
      status: 'unavailable',
    });
  }
  {
    const port = new FakePort();
    const connect = ((id: string) => {
      void id;
      return port as unknown as chrome.runtime.Port;
    }) as KeepassConnect;
    port.disconnect();
    // Disconnected before listeners are attached: postMessage throws.
    assert.deepEqual(await requestKeePassPassword({ extensionId: CHROME_ID, connect }), {
      status: 'unavailable',
    });
  }
  {
    const unused = new FakePort();
    const unusedConnect = fakeConnect(unused);
    assert.deepEqual(
      await requestKeePassPassword({ extensionId: null, connect: unusedConnect.connect }),
      { status: 'unavailable' },
    );
    assert.equal(unused.sent.length, 0, 'no picker is opened without an extension ID');
  }
});

test('KeePassHelper request: abort disconnects the port and ignores later messages', async () => {
  const port = new FakePort();
  const { connect } = fakeConnect(port);
  const controller = new AbortController();
  const pending = requestKeePassPassword({
    extensionId: EDGE_ID,
    connect,
    signal: controller.signal,
  });
  controller.abort();
  assert.deepEqual(await pending, { status: 'aborted' });
  assert.equal(port.disconnected, true);
  port.emit({ cmd: 'insert.password', type: 'password', value: 'late' });

  const already = new AbortController();
  already.abort();
  const unused = new FakePort();
  const neverConnected = fakeConnect(unused);
  assert.deepEqual(
    await requestKeePassPassword({
      extensionId: CHROME_ID,
      connect: neverConnected.connect,
      signal: already.signal,
    }),
    { status: 'aborted' },
  );
  assert.equal(unused.sent.length, 0, 'an aborted request never opens KeePassHelper');
});
