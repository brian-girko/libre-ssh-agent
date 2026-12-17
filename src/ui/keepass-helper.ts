// Client for KeePassHelper's cross-extension credential sharing API.
// https://webextension.org/listing/keepass-helper.html (FAQ 27, version 1.0.3+)

import { cleanKeepassAutomationKey } from '../shared/keepass';

export type KeepassConnect = (extensionId: string) => chrome.runtime.Port;

export type KeePassPasswordResult =
  | { status: 'password'; password: string }
  | { status: 'cancelled' }
  | { status: 'no-password' }
  | { status: 'unavailable' }
  | { status: 'aborted' };

export interface KeePassRequestOptions {
  extensionId: string | null;
  automationKey?: string | null;
  instruction?: string;
  signal?: AbortSignal;
  connect?: KeepassConnect;
}

export interface KeePassProbeOptions {
  extensionId: string | null;
  connect?: KeepassConnect;
  graceMs?: number;
}

function defaultConnect(extensionId: string): chrome.runtime.Port {
  return chrome.runtime.connect(extensionId);
}

// Reading lastError in onDisconnect prevents Chrome from logging an unchecked
// error when the target extension is absent or disabled.
function consumeLastError(): void {
  try {
    if (typeof chrome !== 'undefined' && chrome.runtime) void chrome.runtime.lastError;
  } catch {
    // No extension runtime (unit tests).
  }
}

// KeePassHelper does not expose a management API. A successful port connect
// fires no event, while an absent receiver (or an extension without the
// credential port listener) disconnects. Waiting briefly for that disconnect
// detects support without opening any KeePassHelper UI or requesting any
// manifest permission.
export function isKeePassHelperAvailable(options: KeePassProbeOptions): Promise<boolean> {
  const extensionId = options.extensionId;
  if (!extensionId) return Promise.resolve(false);
  const connect = options.connect ?? defaultConnect;
  const graceMs = options.graceMs ?? 300;
  return new Promise((resolve) => {
    let port: chrome.runtime.Port;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const onDisconnect = (): void => {
      consumeLastError();
      finish(false);
    };

    const finish = (available: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      try {
        port.onDisconnect.removeListener(onDisconnect);
      } catch {
        // The fake port in tests may not implement removeListener.
      }
      try {
        port.disconnect();
      } catch {
        // The port may already be gone.
      }
      resolve(available);
    };

    try {
      port = connect(extensionId);
    } catch {
      resolve(false);
      return;
    }
    port.onDisconnect.addListener(onDisconnect);
    timer = setTimeout(() => finish(true), graceMs);
  });
}

function findPassword(value: unknown): { password: string } | null {
  const messages = Array.isArray(value) ? value : [value];
  for (const message of messages) {
    if (typeof message !== 'object' || message === null) continue;
    const candidate = message as Record<string, unknown>;
    if (candidate.cmd !== 'insert.password') continue;
    return {
      password: typeof candidate.value === 'string' ? candidate.value : '',
    };
  }
  return null;
}

// Opens KeePassHelper's picker without a search query so the user can search
// inside KeePassHelper itself. Only the password message is used; username,
// string-field, and submit messages that KeePassHelper may also send are
// discarded. The returned password is not stored here or anywhere else by
// this module.
export function requestKeePassPassword(options: KeePassRequestOptions): Promise<KeePassPasswordResult> {
  const extensionId = options.extensionId;
  if (!extensionId) return Promise.resolve({ status: 'unavailable' });
  if (options.signal?.aborted) return Promise.resolve({ status: 'aborted' });
  const automationKey = cleanKeepassAutomationKey(options.automationKey);

  const connect = options.connect ?? defaultConnect;
  const signal = options.signal;

  return new Promise((resolve) => {
    let port: chrome.runtime.Port;
    let settled = false;
    let receivedResponse = false;

    const finish = (result: KeePassPasswordResult, disconnect: boolean): void => {
      if (settled) return;
      settled = true;
      try {
        port.onMessage.removeListener(onMessage);
      } catch {
        // Ignore test doubles without removeListener.
      }
      try {
        port.onDisconnect.removeListener(onDisconnect);
      } catch {
        // Ignore test doubles without removeListener.
      }
      signal?.removeEventListener('abort', onAbort);
      if (disconnect) {
        try {
          port.disconnect();
        } catch {
          // The port may already be gone.
        }
      }
      resolve(result);
    };

    const onMessage = (raw: unknown): void => {
      receivedResponse = true;
      const password = findPassword(raw);
      if (!password) return;
      if (password.password.length === 0) finish({ status: 'no-password' }, true);
      else finish({ status: 'password', password: password.password }, true);
    };

    const onDisconnect = (): void => {
      consumeLastError();
      finish(receivedResponse ? { status: 'no-password' } : { status: 'cancelled' }, false);
    };

    const onAbort = (): void => finish({ status: 'aborted' }, true);

    try {
      port = connect(extensionId);
    } catch {
      resolve({ status: 'unavailable' });
      return;
    }

    port.onMessage.addListener(onMessage);
    port.onDisconnect.addListener(onDisconnect);
    signal?.addEventListener('abort', onAbort, { once: true });

    try {
      port.postMessage({
        cmd: 'ask-for-credential',
        instruction: options.instruction ?? 'Select the entry and press Password.',
        stream: true,
        ...(automationKey ? { automationKey } : {}),
      });
    } catch {
      finish({ status: 'unavailable' }, true);
    }
  });
}
