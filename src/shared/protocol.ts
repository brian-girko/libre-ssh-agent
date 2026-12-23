// Message contracts between the service worker, extension pages, and the
// native agent running inside the stock native-client host.

import type { AgentSettings, HostMapping } from '../vault/vault';
import type { KeyAlgorithm } from './keys';
import type { TimedGrantMinutes } from './timed-grant';

export {
  TIMED_GRANT_MINUTES,
  DEFAULT_TIMED_GRANT_MINUTES,
  isTimedGrantMinutes,
} from './timed-grant';
export type { TimedGrantMinutes } from './timed-grant';

export const NATIVE_HOST_NAME = 'com.add0n.node';
export const AGENT_SOURCE = 'ssh-agent';
export const CONFIRM_PAGE = 'data/confirm/confirm.html';
export const SELECT_PAGE = 'data/select/select.html';
export const SIDE_PANEL_PAGE = 'data/sidepanel/sidepanel.html';
export const OPTIONS_PAGE = 'data/options/options.html';
export const MAX_BACKUP_FILE_BYTES = 8 * 1024 * 1024;
export const SIGN_TIMEOUT_MS = 60_000;
export const SELECT_TIMEOUT_MS = 120_000;
export const AUTO_LOCK_MS = 15 * 60_000;
export const PRIVATE_KEY_EXPORT_TTL_MS = 60_000;
export const RECONNECT_ALARM = 'agent-reconnect';

export type AgentRuntimeStatus = 'connecting' | 'online' | 'offline' | 'error';

// Destination learned from OpenSSH's session-bind@openssh.com extension. The
// host key blob and KEX signature are verified in the service worker.
export interface AgentHostBinding {
  hostKeyBlob: string;
  hostFingerprint: string;
  hostKeyType: string;
  sessionId: string;
  kexSignature: string;
  isForwarding: boolean;
}

// native agent (inside native-client) -> extension service worker
export interface AgentReadyMessage {
  source: typeof AGENT_SOURCE;
  type: 'ready';
  socketPath: string;
  pid: number;
}

export interface AgentFatalMessage {
  source: typeof AGENT_SOURCE;
  type: 'fatal';
  error: string;
}

export interface AgentLogMessage {
  source: typeof AGENT_SOURCE;
  type: 'log';
  text: string;
}

export interface AgentListRequest {
  source: typeof AGENT_SOURCE;
  type: 'list-request';
  id: string;
  connectionId: string;
  host: AgentHostBinding | null;
}

export interface AgentSignRequest {
  source: typeof AGENT_SOURCE;
  type: 'sign-request';
  id: string;
  connectionId: string;
  host: AgentHostBinding | null;
  keyBlob: string;
  data: string;
  flags: number;
  expiresAt: number;
}

export interface AgentCancelledMessage {
  source: typeof AGENT_SOURCE;
  type: 'cancelled';
  id: string;
  reason: string;
}

export interface AgentSelectionCancelledMessage {
  source: typeof AGENT_SOURCE;
  type: 'selection-cancelled';
  id: string;
  reason: string;
}

export interface AgentConnectionClosedMessage {
  source: typeof AGENT_SOURCE;
  type: 'connection-closed';
  connectionId: string;
}

export type AgentToExtension =
  | AgentReadyMessage
  | AgentFatalMessage
  | AgentLogMessage
  | AgentListRequest
  | AgentSignRequest
  | AgentCancelledMessage
  | AgentSelectionCancelledMessage
  | AgentConnectionClosedMessage;

// extension service worker -> native agent (sent as native-client post-message data)
export interface IdentityKey {
  blob: string;
  comment: string;
}

export interface ExtensionIdentitiesResponse {
  type: 'identities';
  id: string;
  keys: IdentityKey[];
}

export interface ExtensionSignResponse {
  type: 'sign-response';
  id: string;
  ok: boolean;
  signature?: string;
  algorithm?: string;
  reason?: string;
}

export type ExtensionToAgent = ExtensionIdentitiesResponse | ExtensionSignResponse;

export interface PublicKeyInfo {
  id: string;
  name: string;
  algorithm: KeyAlgorithm;
  fingerprint: string;
  publicKeyLine: string;
  createdAt: number;
  rsaBits?: number;
  passphraseProtected: boolean;
}

export interface DecryptedKeyInfo {
  keyId: string;
  keyName: string;
  decryptedAt: number;
  // Wall-clock expiry for display. Null means the key stays decrypted until
  // lock, revoke, or restart. Enforcement uses a monotonic deadline in the
  // worker.
  expiresAt: number | null;
}

export type DestinationSelectionMode = 'session' | 'timed';

export interface DestinationSelectionView {
  fingerprint: string;
  keyType: string;
  label: string | null;
  mode: DestinationSelectionMode;
  keyIds: string[];
  keyNames: string[];
  startedAt: number;
  expiresAt: number | null;
}

export interface PrivateKeyExportAuthorization {
  token: string;
  encrypted: boolean;
}

export interface PrivateKeyExportResult {
  keyText: string;
  encrypted: boolean;
}

export interface AgentStatus {
  status: AgentRuntimeStatus;
  ready: boolean;
  socketPath: string | null;
  error: string | null;
  envCommand: string | null;
}

export interface VaultState {
  status: 'none' | 'locked' | 'unlocked';
  keyCount: number;
  autoLockMs: number;
  error: string | null;
}

export interface KeepassHelperSettings {
  defaultId: string | null;
  customId: string | null;
  effectiveId: string | null;
}

export interface UiState {
  vault: VaultState;
  agent: AgentStatus;
  keys: PublicKeyInfo[];
  decryptedKeys: DecryptedKeyInfo[];
  settings: AgentSettings;
  destinationSelections: DestinationSelectionView[];
  keepassHelper: KeepassHelperSettings;
  autoLockEnabled: boolean;
  sshAgentSocketPath: string;
}

export interface BackupExportResult {
  filename: string;
  content: string;
}

export interface ConfirmView {
  requestId: string;
  keyId: string;
  keyName: string;
  fingerprint: string;
  algorithm: string;
  expiresAt: number;
  queueLength: number;
  hostFingerprint: string | null;
  hostLabel: string | null;
  isForwarding: boolean;
  passphraseProtected: boolean;
  keyPasswordCached: boolean;
  keepassHelperId: string | null;
  timedDecryptionMinutes: TimedGrantMinutes;
}

// "allow-session" and "allow-timed" control how long a password-protected key
// stays decrypted after this signing request. The decrypted key signs without
// a confirmation window when the connection is picker-authorized or an active
// destination selection covers it.
export type ConfirmDecision = 'allow-once' | 'allow-session' | 'allow-timed' | 'reject';

export interface SelectionCandidate {
  id: string;
  name: string;
  algorithm: KeyAlgorithm;
  fingerprint: string;
  createdAt: number;
  rsaBits?: number;
  passphraseProtected: boolean;
}

export type SelectionAction = 'send-once' | 'send-session' | 'send-timed';

export interface SelectionView {
  requestId: string;
  hostLabel: string | null;
  hostFingerprint: string | null;
  hostKeyType: string | null;
  isForwarding: boolean;
  unbound: boolean;
  warning: string | null;
  candidates: SelectionCandidate[];
  selectedIds: string[];
  expiresAt: number;
  selectionTimedMinutes: TimedGrantMinutes;
}

export type RpcRequest =
  | { type: 'ui:get-state' }
  | { type: 'vault:create'; password: string }
  | { type: 'vault:unlock'; password: string }
  | { type: 'vault:lock' }
  | { type: 'vault:change-password'; currentPassword: string; newPassword: string }
  | { type: 'key:generate'; name: string; keyType: 'ed25519' | 'ecdsa-p384' | 'rsa-3072' | 'rsa-4096'; passphrase?: string }
  | { type: 'key:import'; name: string; fileText: string }
  | { type: 'key:delete'; id: string }
  | { type: 'key:rename'; id: string; name: string }
  | { type: 'key:authorize-export'; id: string; masterPassword: string; keyPassword?: string }
  | { type: 'key:confirm-export'; token: string }
  | { type: 'key:cancel-export'; token: string }
  | { type: 'ui:revoke-decrypted-keys' }
  | { type: 'ui:remove-destination-selection'; fingerprint: string }
  | { type: 'ui:reconnect' }
  | { type: 'ui:update-settings'; settings: Partial<AgentSettings> }
  | { type: 'ui:update-keepass-settings'; extensionId: string | null }
  | { type: 'ui:update-auto-lock'; enabled: boolean }
  | { type: 'ui:update-agent-socket-path'; path: string }
  | { type: 'ui:generate-agent-socket-path' }
  | { type: 'backup:export'; masterPassword: string }
  | { type: 'backup:import'; password: string; fileText: string }
  | { type: 'confirm:get-state' }
  | { type: 'confirm:decide'; requestId: string; decision: ConfirmDecision; keyPassword?: string; durationMinutes?: TimedGrantMinutes }
  | { type: 'select:get-state'; requestId: string }
  | {
    type: 'select:decide';
    requestId: string;
    keyIds: string[];
    action: SelectionAction;
    durationMinutes?: TimedGrantMinutes;
  };

export interface RpcError {
  code: string;
  message: string;
}

export type RpcResponse<T = unknown> =
  | { ok: true; data: T }
  | { ok: false; error: RpcError };

// service worker -> extension pages (broadcast)
export interface ConfirmStateChangedMessage {
  type: 'confirm:state-changed';
}

export interface AgentStateChangedMessage {
  type: 'agent:state-changed';
}

export interface ConfirmCloseMessage {
  type: 'confirm:close';
}

export interface SelectCloseMessage {
  type: 'select:close';
  requestId: string;
}

export type PushMessage =
  | ConfirmStateChangedMessage
  | AgentStateChangedMessage
  | ConfirmCloseMessage
  | SelectCloseMessage;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isAgentMessage(value: unknown): value is AgentToExtension {
  return isRecord(value) && value.source === AGENT_SOURCE && typeof value.type === 'string';
}

export function isPushMessage(value: unknown): value is PushMessage {
  return isRecord(value) && typeof value.type === 'string';
}

export type { AgentSettings, HostMapping };
