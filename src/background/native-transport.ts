// Chrome native-messaging supervisor for the stock `com.add0n.node` host.
//
// The service worker owns one native port and sends native-client's `script`
// command with AGENT_SOURCE. That script runs the SSH agent server in-process:
// there is no helper binary, child process, or daemon.
//
// An active native port keeps the service worker alive. If the port, host, or
// agent script goes away this class tears down state and reconnects with backoff
// plus an alarm fallback.

import { AGENT_SOURCE } from './agent-script.generated';
import { agentEnvCommand } from '../shared/agent-socket';
import {
  AGENT_SOURCE as AGENT_SOURCE_ID,
  AgentStatus,
  AgentToExtension,
  ExtensionToAgent,
  isAgentMessage,
  isRecord,
  NATIVE_HOST_NAME,
  RECONNECT_ALARM,
} from '../shared/protocol';

export interface NativeTransportCallbacks {
  getSocketPath(): string | null;
  onAgentMessage(message: AgentToExtension): void;
  onAgentReady(socketPath: string): void;
  onAgentDown(reason: string): void;
  onStateChanged(): void;
}

// Built-in Node modules the agent script is allowed to require through
// native-client's script VM. This list is the complete set of host access.
const AGENT_PERMISSIONS = ['net', 'fs', 'path', 'buffer', 'process', 'crypto', 'timers'];

function friendlyNativeError(raw: string): string {
  const text = raw || '';
  if (/not found|Specified native messaging host/i.test(text)) {
    return 'Native host "com.add0n.node" is not installed. Run "npm run setup" in the project directory, then click Reconnect.';
  }
  if (/forbidden/i.test(text)) {
    return 'This extension is not allowed to use the native host. Run "npm run setup" so native-client whitelists this extension ID.';
  }
  return `Native host error: ${text || 'disconnected'}`;
}

export class NativeTransport {
  private port: chrome.runtime.Port | null = null;
  private uuid: string | null = null;
  private opening = false;
  private ready = false;
  private socketPath: string | null = null;
  private status: AgentStatus['status'] = 'offline';
  private error: string | null = null;
  private attempts = 0;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private alarmArmed = false;
  private startToken = 0;

  constructor(private readonly callbacks: NativeTransportCallbacks) {}

  getStatus(): AgentStatus {
    const envCommand = this.ready && this.socketPath
      ? agentEnvCommand(this.socketPath)
      : null;
    return {
      status: this.status,
      ready: this.ready,
      socketPath: this.ready ? this.socketPath : null,
      error: this.error,
      envCommand,
    };
  }

  postToAgent(message: ExtensionToAgent): boolean {
    const port = this.port;
    const uuid = this.uuid;
    if (!port || !uuid || !this.ready) return false;
    try {
      port.postMessage({ cmd: 'post-message', uuid, data: message });
      return true;
    } catch {
      return false;
    }
  }

  // Stops the current native session and starts a fresh one with the latest
  // configured socket path. The intentional disconnect is not treated as an
  // agent failure and does not trigger backoff.
  restart(): void {
    this.startToken++;
    this.clearReconnect();
    this.opening = false;
    const previous = this.port;
    this.port = null;
    this.uuid = null;
    this.ready = false;
    this.socketPath = null;
    this.status = 'connecting';
    this.error = null;
    this.attempts = 0;
    if (previous) {
      try {
        previous.disconnect();
      } catch {
        // Already disconnected.
      }
    }
    void this.start();
  }

  async start(): Promise<void> {
    if (this.port || this.opening) return;
    this.opening = true;
    const token = ++this.startToken;
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    try {
      if (!chrome.runtime?.connectNative) {
        this.status = 'error';
        this.error = 'Native messaging is not available in this browser.';
        this.callbacks.onStateChanged();
        return;
      }
      const platformInfo = await chrome.runtime.getPlatformInfo();
      if (token !== this.startToken) return;
      if (platformInfo.os !== 'linux' && platformInfo.os !== 'mac') {
        // Permanent: unsupported OS. Do not keep retrying.
        this.status = 'error';
        this.error = 'The SSH agent is supported on Linux and macOS only.';
        this.callbacks.onStateChanged();
        return;
      }

      const socketPath = this.callbacks.getSocketPath();
      if (!socketPath || !socketPath.startsWith('/')) {
        this.status = 'error';
        this.error = 'The SSH agent socket path is missing or invalid. Save a valid path in Settings.';
        this.callbacks.onStateChanged();
        return;
      }

      this.status = 'connecting';
      this.error = null;
      let port: chrome.runtime.Port;
      try {
        port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
      } catch (error) {
        this.status = 'error';
        this.error = friendlyNativeError(error instanceof Error ? error.message : String(error));
        this.scheduleReconnect();
        this.callbacks.onStateChanged();
        return;
      }

      const uuid = crypto.randomUUID();
      this.port = port;
      this.uuid = uuid;
      this.ready = false;
      this.socketPath = null;
      this.callbacks.onStateChanged();

      port.onMessage.addListener((message: unknown) => {
        if (this.port !== port) return;
        this.handleNativeMessage(message);
      });
      port.onDisconnect.addListener(() => {
        if (this.port !== port) return;
        const rawError = chrome.runtime.lastError?.message || '';
        this.port = null;
        this.uuid = null;
        this.ready = false;
        this.socketPath = null;
        this.status = rawError ? 'error' : 'offline';
        this.error = rawError
          ? friendlyNativeError(rawError)
          : 'The native host disconnected. Reconnecting…';
        this.callbacks.onAgentDown(this.error);
        this.scheduleReconnect();
        this.callbacks.onStateChanged();
      });

      try {
        // Stock native-client executes this source in its script VM session.
        port.postMessage({
          cmd: 'script',
          uuid,
          permissions: AGENT_PERMISSIONS,
          args: [socketPath],
          script: AGENT_SOURCE,
        });
      } catch (error) {
        this.failPort(port, friendlyNativeError(error instanceof Error ? error.message : String(error)));
      }
    } catch (error) {
      this.status = 'error';
      this.error = error instanceof Error ? error.message : 'Could not start the native host.';
      this.callbacks.onStateChanged();
      this.scheduleReconnect();
    } finally {
      if (token === this.startToken) this.opening = false;
    }
  }

  private handleNativeMessage(raw: unknown): void {
    if (!isRecord(raw) || raw.source !== AGENT_SOURCE_ID) return;
    if (raw.type === 'ready') {
      if (typeof raw.socketPath !== 'string' || !raw.socketPath.startsWith('/')) {
        this.failPort(this.port!, 'The native SSH agent reported an invalid socket path.');
        return;
      }
      if (!this.ready) {
        this.ready = true;
        this.socketPath = raw.socketPath;
        this.status = 'online';
        this.error = null;
        this.attempts = 0;
        this.clearReconnect();
        this.callbacks.onAgentReady(raw.socketPath);
      }
      this.callbacks.onStateChanged();
      return;
    }
    if (raw.type === 'fatal') {
      const port = this.port;
      if (port) {
        this.failPort(port, typeof raw.error === 'string' ? raw.error : 'The native SSH agent failed.');
      }
      return;
    }
    if (raw.type === 'log') return; // Diagnostics from the agent script are not surfaced.
    if (!isAgentMessage(raw)) return;
    this.callbacks.onAgentMessage(raw);
  }

  // Tears down the current port and reports a failure. The onDisconnect listener
  // ignores the resulting event because the port reference is cleared first.
  private failPort(port: chrome.runtime.Port, reason: string): void {
    if (this.port === port) {
      this.port = null;
      this.uuid = null;
    }
    this.ready = false;
    this.socketPath = null;
    this.status = 'error';
    this.error = reason;
    try {
      port.disconnect();
    } catch {
      // Already disconnected.
    }
    this.callbacks.onAgentDown(reason);
    this.scheduleReconnect();
    this.callbacks.onStateChanged();
  }

  private scheduleReconnect(): void {
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.attempts = Math.min(this.attempts + 1, 6);
    const delay = Math.min(1000 * 2 ** (this.attempts - 1), 30_000);
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      void this.start();
    }, delay);
    if (!this.alarmArmed) {
      this.alarmArmed = true;
      chrome.alarms.create(RECONNECT_ALARM, { delayInMinutes: 0.5, periodInMinutes: 0.5 }).catch(() => {
        this.alarmArmed = false;
      });
    }
  }

  private clearReconnect(): void {
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.alarmArmed) {
      this.alarmArmed = false;
      chrome.alarms.clear(RECONNECT_ALARM).catch(() => {});
    }
  }
}
