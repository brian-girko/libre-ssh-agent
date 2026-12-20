// Service worker: key lifecycle, agent requests, approvals.
//
// All decrypted key material and all pending approvals live only in this
// worker's memory. chrome.storage.local keeps one plaintext record with
// individual encrypted private-key blobs, agent settings, and destination
// mappings, plus KeePassHelper queries (metadata only; never passwords).
// Settings and mappings stay readable while private keys are locked.

import {
  AgentHostBinding,
  AgentListRequest,
  AgentSignRequest,
  AgentStatus,
  AgentToExtension,
  AUTO_LOCK_MS,
  CONFIRM_PAGE,
  ConfirmDecision,
  BackupExportResult,
  ConfirmView,
  ExtensionSignResponse,
  HostMappingView,
  IdentityKey,
  isRecord,
  isTimedGrantMinutes,
  PrivateKeyExportAuthorization,
  PrivateKeyExportResult,
  PRIVATE_KEY_EXPORT_TTL_MS,
  PublicKeyInfo,
  PushMessage,
  RECONNECT_ALARM,
  RpcRequest,
  RpcResponse,
  OPTIONS_PAGE,
  SELECT_PAGE,
  SELECT_TIMEOUT_MS,
  SelectionCandidate,
  SelectionView,
  SessionGrantInfo,
  SIDE_PANEL_PAGE,
  SIGN_TIMEOUT_MS,
  UiState,
  VaultState,
} from '../shared/protocol';
import { fromBase64, toBase64 } from '../shared/bytes';
import {
  BackupError,
  decryptBackup,
  encryptBackup,
  type BackupPayload,
} from '../shared/backup';
import { verifyHostKeyBinding } from '../shared/hostkey';
import {
  generateAgentSocketPath,
  normalizeAgentSocketPath,
  SSH_AGENT_SOCKET_PATH_STORAGE_KEY,
} from '../shared/agent-socket';
import {
  APP_PREFERENCES_STORAGE_KEY,
  AppPreferences,
  defaultKeePassHelperId,
  normalizeCustomKeepassHelperId,
  parseAppPreferences,
  resolveKeePassHelperId,
} from '../shared/keepass';
import {
  fingerprint,
  generateEcdsaP384Material,
  generateEd25519Material,
  generateRsaMaterial,
  importSigningKey,
  KeyAlgorithm,
  normalizeKeyName,
  publicBlobFromJwk,
  publicKeyLine,
  signWithKey,
  signatureAlgorithmFor,
  SigningKey,
  UnsupportedKeyError,
} from '../shared/keys';
import { exportPrivateKeyOpenSsh } from '../shared/key-export';
import {
  encryptOpenSshPrivateKey,
  inspectOpenSshPrivateKey,
  OpenSshImportError,
  parseOpenSshPrivateKey,
} from '../shared/openssh';
import {
  AgentSettings,
  changeVaultPassword,
  createVaultRecord,
  DEFAULT_AGENT_SETTINGS,
  HostMapping,
  isLegacyVaultRecord,
  LegacyStoredKey,
  MAX_KEY_COUNT,
  MAX_HOST_MAPPINGS,
  MIN_PASSWORD_LENGTH,
  PreviousVaultRecord,
  PrivateKeyFormat,
  PrivateKeyPayload,
  sealPrivateKey,
  StoredKey,
  unsealPrivateKey,
  unlockLegacyVaultRecord,
  unlockVaultRecord,
  unwrapPrivateJwk,
  validateNewMasterPassword,
  validateStoredVaultRecord,
  validateVaultRecord,
  verifyVaultPassword,
  VAULT_FORMAT,
  VAULT_STORAGE_KEY,
  VaultError,
  VaultRecord,
  VaultRecordBase,
} from '../vault/vault';
import { NativeTransport } from './native-transport';

class RpcFailure extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
    this.name = 'RpcFailure';
  }
}

interface UnlockedSession {
  masterKey: CryptoKey;
  signingKeys: Map<string, SigningKey>;
}

interface SignWork {
  id: string;
  connectionId: string;
  keyId: string;
  keyName: string;
  fingerprint: string;
  algorithmLabel: string;
  flags: number;
  data: Uint8Array;
  hostFingerprint: string | null;
  hostLabel: string | null;
  isForwarding: boolean;
  passphraseProtected: boolean;
}

interface PendingSign extends SignWork {
  receivedAt: number;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
}

interface HeldUnlockBase {
  id: string;
  connectionId: string;
  deadline: number;
  timer: ReturnType<typeof setTimeout>;
}

interface HeldUnlockList extends HeldUnlockBase {
  kind: 'list';
  message: AgentListRequest;
}

interface HeldUnlockSign extends HeldUnlockBase {
  kind: 'sign';
  message: AgentSignRequest;
}

type HeldUnlockRequest = HeldUnlockList | HeldUnlockSign;

interface VerifiedHost {
  fingerprint: string;
  keyType: string;
  isForwarding: boolean;
}

interface PendingSelection {
  id: string;
  connectionId: string;
  host: VerifiedHost | null;
  hostLabel: string | null;
  candidates: StoredKey[];
  defaultSelectedIds: string[];
  firstContact: boolean;
  warning: string | null;
  rememberDefault: boolean;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
  windowId: number | null;
  opening: Promise<void> | null;
  settled: boolean;
}

let session: UnlockedSession | null = null;
let autoLockEnabled = false;
let agentSocketPath: string | null = null;
let autoLockTimer: ReturnType<typeof setTimeout> | null = null;

const pendingQueue: PendingSign[] = [];
let activeRequestId: string | null = null;
let confirmWindowId: number | null = null;
let confirmOpening: Promise<void> | null = null;
const closingWindows = new Set<number>();

// Requests that arrived while the vault was locked wait for one unlock window.
// Waiting uses the request's normal lifetime; it does not add a second timeout.
const heldUnlockRequests = new Map<string, HeldUnlockRequest>();
let unlockWindowId: number | null = null;
let unlockWindowOpening: Promise<void> | null = null;

const sessionGrants = new Map<string, SessionGrantInfo>();
// Decrypted signing keys for password-protected key grants. Unlike the
// unprotected keys loaded at unlock, these entries exist only while their grant
// is active and are removed whenever that grant ends.
const grantSigningKeys = new Map<string, SigningKey>();

// Timed grants are enforced with a monotonic deadline, never by comparing the
// wall clock. The wall-clock value in SessionGrantInfo is only for display.
interface GrantDeadline {
  deadline: number;
  timer: ReturnType<typeof setTimeout> | null;
}
const grantDeadlines = new Map<string, GrantDeadline>();

interface PrivateKeyExportTicket {
  keyId: string;
  keyText: string;
  encrypted: boolean;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
}

// One-time authorizations created after master-password re-entry. The prepared
// OpenSSH text stays in worker memory only until it is collected, cancelled,
// expires, or the vault locks.
const exportTickets = new Map<string, PrivateKeyExportTicket>();

function clearExportTickets(): void {
  for (const ticket of exportTickets.values()) {
    clearTimeout(ticket.timer);
    ticket.keyText = '';
  }
  exportTickets.clear();
}

// Per-connection state for the keys the user chose to advertise. The native
// agent also enforces this set at the socket, but the worker re-checks it when
// a signature is requested so a client cannot skip the selection.
const selectionByConnection = new Map<string, Set<string>>();
const pendingSelections = new Map<string, PendingSelection>();
const selectionWindows = new Map<number, string>();

// Incremented whenever the native agent goes away. An approval that was being
// signed across that boundary must not deliver a signature or create a grant.
let agentEpoch = 0;

let vaultChain: Promise<unknown> = Promise.resolve();

function withVaultGate<T>(task: () => Promise<T>): Promise<T> {
  const result = vaultChain.then(task, task);
  vaultChain = result.then(
    () => undefined,
    () => undefined,
  );
  return result;
}

// Preference writes are serialized so two open extension pages cannot
// overwrite each other.
let preferencesChain: Promise<unknown> = Promise.resolve();

function withPreferencesGate<T>(task: () => Promise<T>): Promise<T> {
  const result = preferencesChain.then(task, task);
  preferencesChain = result.then(
    () => undefined,
    () => undefined,
  );
  return result;
}

async function loadPreferences(): Promise<AppPreferences> {
  const data = await chrome.storage.local.get(APP_PREFERENCES_STORAGE_KEY);
  return parseAppPreferences(data[APP_PREFERENCES_STORAGE_KEY]);
}

function currentUserAgent(): string {
  return typeof navigator !== 'undefined' && typeof navigator.userAgent === 'string'
    ? navigator.userAgent
    : '';
}

function keepassHelperSettings(preferences: AppPreferences): {
  defaultId: string | null;
  customId: string | null;
  effectiveId: string | null;
} {
  const userAgent = currentUserAgent();
  return {
    defaultId: defaultKeePassHelperId(userAgent),
    customId: preferences.keepassHelperExtensionId,
    effectiveId: resolveKeePassHelperId(preferences.keepassHelperExtensionId, userAgent),
  };
}

async function updateKeepassSettings(extensionId: string | null): Promise<null> {
  const normalized = normalizeCustomKeepassHelperId(extensionId);
  if (!normalized.ok) fail('invalid-extension-id', normalized.message);
  return withPreferencesGate(async () => {
    const preferences = await loadPreferences();
    const next: AppPreferences = {
      ...preferences,
      keepassHelperExtensionId: normalized.value,
    };
    await chrome.storage.local.set({ [APP_PREFERENCES_STORAGE_KEY]: next });
    return null;
  });
}

async function loadAgentSocketPath(): Promise<string | null> {
  const data = await chrome.storage.local.get(SSH_AGENT_SOCKET_PATH_STORAGE_KEY);
  const normalized = normalizeAgentSocketPath(data[SSH_AGENT_SOCKET_PATH_STORAGE_KEY]);
  return normalized.ok ? normalized.value : null;
}

// Generates and stores one unique path per browser profile on first use, then
// reuses it across agent restarts. Must be called within withPreferencesGate.
async function ensureAgentSocketPath(): Promise<string> {
  const existing = await loadAgentSocketPath();
  if (existing) return existing;
  const generated = generateAgentSocketPath();
  await chrome.storage.local.set({ [SSH_AGENT_SOCKET_PATH_STORAGE_KEY]: generated });
  return generated;
}

async function currentAgentSocketPath(): Promise<string> {
  if (agentSocketPath) return agentSocketPath;
  return withPreferencesGate(async () => {
    agentSocketPath = await ensureAgentSocketPath();
    return agentSocketPath;
  });
}

async function updateAgentSocketPath(path: unknown): Promise<null> {
  const normalized = normalizeAgentSocketPath(path);
  if (!normalized.ok) fail('invalid-socket-path', normalized.message);
  return withPreferencesGate(async () => {
    const previous = await ensureAgentSocketPath();
    agentSocketPath = normalized.value;
    if (previous === normalized.value) return null;
    await chrome.storage.local.set({ [SSH_AGENT_SOCKET_PATH_STORAGE_KEY]: normalized.value });
    transport.restart();
    return null;
  });
}

async function generateNewAgentSocketPath(): Promise<null> {
  return withPreferencesGate(async () => {
    const generated = generateAgentSocketPath();
    await chrome.storage.local.set({ [SSH_AGENT_SOCKET_PATH_STORAGE_KEY]: generated });
    agentSocketPath = generated;
    transport.restart();
    return null;
  });
}

async function updateAutoLock(enabled: boolean): Promise<null> {
  if (typeof enabled !== 'boolean') fail('invalid-auto-lock', 'Invalid auto-lock setting.');
  return withPreferencesGate(async () => {
    const preferences = await loadPreferences();
    const next: AppPreferences = { ...preferences, autoLockEnabled: enabled };
    await chrome.storage.local.set({ [APP_PREFERENCES_STORAGE_KEY]: next });
    autoLockEnabled = enabled;
    if (session) {
      if (enabled) armAutoLock();
      else clearAutoLock();
    }
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

const transport = new NativeTransport({
  getSocketPath: () => agentSocketPath,
  onAgentMessage: (message) => {
    void handleAgentMessage(message);
  },
  onAgentReady: () => {
    broadcast({ type: 'agent:state-changed' });
  },
  onAgentDown: (reason) => {
    handleAgentDown(reason);
  },
  onStateChanged: () => {
    broadcast({ type: 'agent:state-changed' });
  },
});

// --- utilities --------------------------------------------------------------

function broadcast(message: PushMessage): void {
  try {
    const maybePromise = chrome.runtime.sendMessage(message) as Promise<unknown> | undefined;
    if (maybePromise && typeof maybePromise.catch === 'function') maybePromise.catch(() => {});
  } catch {
    // No extension page is listening right now.
  }
}

function rpcError(error: unknown): { code: string; message: string } {
  if (error instanceof RpcFailure) return { code: error.code, message: error.message };
  if (error instanceof VaultError) return { code: error.code, message: error.message };
  if (error instanceof OpenSshImportError) return { code: error.code, message: error.message };
  if (error instanceof BackupError) return { code: error.code, message: error.message };
  if (error instanceof UnsupportedKeyError) return { code: 'unsupported-key', message: error.message };
  console.error('[ssh-agent] unexpected error:', error instanceof Error ? error.message : error);
  return { code: 'internal', message: 'Something went wrong. Check the extension service worker console.' };
}

function fail(code: string, message: string): never {
  throw new RpcFailure(code, message);
}

function isExtensionPage(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id) return false;
  const base = chrome.runtime.getURL('');
  return typeof sender.url === 'string' && sender.url.startsWith(base);
}

function isConfirmPage(sender: chrome.runtime.MessageSender): boolean {
  return isExtensionPage(sender) && sender.url === chrome.runtime.getURL(CONFIRM_PAGE);
}

function isSelectPage(sender: chrome.runtime.MessageSender): boolean {
  return isExtensionPage(sender) && typeof sender.url === 'string' &&
    sender.url.startsWith(chrome.runtime.getURL(SELECT_PAGE));
}

function isSidePanelPage(sender: chrome.runtime.MessageSender): boolean {
  return isExtensionPage(sender) && sender.url === chrome.runtime.getURL(SIDE_PANEL_PAGE);
}

function isOptionsPage(sender: chrome.runtime.MessageSender): boolean {
  return isExtensionPage(sender) && sender.url === chrome.runtime.getURL(OPTIONS_PAGE);
}

// Verifies the session-bind@openssh.com fields forwarded by the agent. A
// destination is trusted only when the server's KEX signature checks out;
// otherwise the connection is treated as having no destination.
async function resolveHost(host: AgentHostBinding | null | undefined): Promise<VerifiedHost | null> {
  if (!host || typeof host !== 'object') return null;
  if (
    typeof host.hostKeyBlob !== 'string' || typeof host.sessionId !== 'string' ||
    typeof host.kexSignature !== 'string' || typeof host.hostKeyType !== 'string' ||
    typeof host.hostFingerprint !== 'string'
  ) {
    return null;
  }
  try {
    const verified = await verifyHostKeyBinding({
      hostKeyBlob: host.hostKeyBlob,
      sessionId: host.sessionId,
      kexSignature: host.kexSignature,
    });
    if (!verified) return null;
    const computed = await fingerprint(fromBase64(host.hostKeyBlob));
    return {
      fingerprint: computed,
      keyType: host.hostKeyType.slice(0, 64),
      isForwarding: host.isForwarding === true,
    };
  } catch {
    return null;
  }
}

function normalizeSettings(value: unknown): AgentSettings {
  const raw = value && typeof value === 'object' && !Array.isArray(value)
    ? value as Partial<AgentSettings>
    : {};
  const unboundPolicy = raw.unboundPolicy === 'none'
    ? 'none'
    : raw.unboundPolicy === 'offer-all'
      ? 'offer-all'
      : 'ask';
  return {
    alwaysConfirmSelection: typeof raw.alwaysConfirmSelection === 'boolean'
      ? raw.alwaysConfirmSelection
      : DEFAULT_AGENT_SETTINGS.alwaysConfirmSelection,
    allowForwarding: typeof raw.allowForwarding === 'boolean'
      ? raw.allowForwarding
      : DEFAULT_AGENT_SETTINGS.allowForwarding,
    unboundPolicy,
    timedGrantMinutes: isTimedGrantMinutes(raw.timedGrantMinutes)
      ? raw.timedGrantMinutes
      : DEFAULT_AGENT_SETTINGS.timedGrantMinutes,
  };
}

function sessionSettings(record: VaultRecordBase): AgentSettings {
  return normalizeSettings(record.settings);
}

function mappingFor(record: VaultRecordBase, host: VerifiedHost): HostMapping | undefined {
  return (record.hostMappings ?? []).find((mapping) => mapping.fingerprint === host.fingerprint);
}

function hostMappingViews(record: VaultRecordBase): HostMappingView[] {
  const names = new Map(record.keys.map((key) => [key.id, key.name]));
  return (record.hostMappings ?? []).map((mapping) => ({
    fingerprint: mapping.fingerprint,
    keyType: mapping.keyType,
    label: mapping.label ?? null,
    keyIds: mapping.keyIds,
    keyNames: mapping.keyIds
      .map((id) => names.get(id))
      .filter((name): name is string => !!name),
  }));
}

function postIdentities(id: string, keys: IdentityKey[]): void {
  transport.postToAgent({ type: 'identities', id, keys });
}

function keyRequiresPassphrase(key: StoredKey): boolean {
  return key.privateKeyFormat !== 'jwk';
}

function publicInfo(key: StoredKey): PublicKeyInfo {
  return {
    id: key.id,
    name: key.name,
    algorithm: key.algorithm,
    fingerprint: key.fingerprint,
    publicKeyLine: publicKeyLine(key.algorithm, fromBase64(key.publicBlob), key.name),
    createdAt: key.createdAt,
    rsaBits: key.rsaBits,
    passphraseProtected: keyRequiresPassphrase(key),
  };
}

function armGrantTimer(keyId: string, entry: GrantDeadline): void {
  const remaining = entry.deadline - performance.now();
  entry.timer = setTimeout(() => {
    if (grantDeadlines.get(keyId) !== entry) return;
    if (performance.now() < entry.deadline) {
      // Timers may fire slightly early. Keep the grant until its actual
      // monotonic deadline instead of treating an early callback as expiry.
      armGrantTimer(keyId, entry);
      return;
    }
    deleteGrant(keyId, true);
  }, Math.max(1, Math.ceil(remaining)));
}

function deleteGrant(keyId: string, notify: boolean): boolean {
  const entry = grantDeadlines.get(keyId);
  if (entry) {
    if (entry.timer !== null) clearTimeout(entry.timer);
    grantDeadlines.delete(keyId);
  }
  grantSigningKeys.delete(keyId);
  const removed = sessionGrants.delete(keyId);
  if (removed && notify) broadcast({ type: 'agent:state-changed' });
  return removed;
}

function clearAllGrants(): void {
  for (const entry of grantDeadlines.values()) {
    if (entry.timer !== null) clearTimeout(entry.timer);
  }
  grantDeadlines.clear();
  grantSigningKeys.clear();
  sessionGrants.clear();
}

function expireDueGrants(): void {
  const now = performance.now();
  for (const [keyId, entry] of grantDeadlines) {
    if (now >= entry.deadline) deleteGrant(keyId, true);
  }
}

function grantIsActive(keyId: string): boolean {
  const grant = sessionGrants.get(keyId);
  if (!grant) return false;
  if (grant.expiresAt === null) return true;
  const entry = grantDeadlines.get(keyId);
  if (!entry || performance.now() >= entry.deadline) {
    deleteGrant(keyId, true);
    return false;
  }
  return true;
}

function setGrant(keyId: string, keyName: string, durationMs?: number, cachedSigningKey?: SigningKey): void {
  deleteGrant(keyId, false);
  if (cachedSigningKey) grantSigningKeys.set(keyId, cachedSigningKey);
  const grantedAt = Date.now();
  sessionGrants.set(keyId, {
    keyId,
    keyName,
    grantedAt,
    expiresAt: durationMs === undefined ? null : grantedAt + durationMs,
  });
  if (durationMs !== undefined) {
    const entry: GrantDeadline = {
      deadline: performance.now() + durationMs,
      timer: null,
    };
    grantDeadlines.set(keyId, entry);
    armGrantTimer(keyId, entry);
  }
}

function grantList(): SessionGrantInfo[] {
  expireDueGrants();
  return [...sessionGrants.values()].sort((a, b) => a.grantedAt - b.grantedAt);
}

// --- auto-lock and session state ------------------------------------------

function clearAutoLock(): void {
  if (autoLockTimer) {
    clearTimeout(autoLockTimer);
    autoLockTimer = null;
  }
}

function armAutoLock(): void {
  clearAutoLock();
  if (!autoLockEnabled) return;
  autoLockTimer = setTimeout(() => {
    autoLockTimer = null;
    void withVaultGate(async () => {
      doLock();
    });
  }, AUTO_LOCK_MS);
}

function touchVault(): void {
  if (session) armAutoLock();
}

async function exportBackup(masterPassword: string): Promise<BackupExportResult> {
  if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
    fail('invalid-password', 'Enter your master password.');
  }
  return withVaultGate(() => withPreferencesGate(async () => {
    const stored = await readStoredVaultState();
    if (stored.kind === 'none') fail('no-vault', 'Create a vault before exporting a backup.');
    if (stored.kind === 'invalid') fail('invalid-vault', stored.error);
    if (stored.kind === 'legacy' || stored.record.format !== VAULT_FORMAT) {
      fail('vault-needs-upgrade', 'Unlock the vault in the side panel once to finish upgrading it before exporting a backup.');
    }
    const record = stored.record as VaultRecord;
    try {
      await verifyVaultPassword(record, masterPassword);
    } catch (error) {
      if (error instanceof VaultError) fail(error.code, error.message);
      throw error;
    }
    const preferences = await loadPreferences();
    try {
      return await encryptBackup({
        vault: record,
        preferences,
      }, masterPassword);
    } catch (error) {
      if (error instanceof BackupError) fail(error.code, error.message);
      throw error;
    }
  }));
}

async function importBackup(password: string, fileText: string): Promise<null> {
  // Decrypt and validate completely before touching local storage.
  let payload: BackupPayload;
  try {
    payload = await decryptBackup(fileText, password);
  } catch (error) {
    if (error instanceof BackupError) fail(error.code, error.message);
    throw error;
  }
  return withVaultGate(() => withPreferencesGate(async () => {
    // Cancel any active session, pending approvals, and temporary grants
    // before replacing the data they refer to. Requests waiting for an unlock
    // belong to the old vault and must not resume against the imported one.
    failAllHeldUnlockRequests(true);
    doLock();
    await chrome.storage.local.set({
      [VAULT_STORAGE_KEY]: payload.vault,
      [APP_PREFERENCES_STORAGE_KEY]: payload.preferences,
    });
    await chrome.storage.local.remove('keepassQueries');
    autoLockEnabled = payload.preferences.autoLockEnabled;
    broadcast({ type: 'agent:state-changed' });
    return null;
  }));
}

function doLock(): void {
  clearAutoLock();
  session = null;
  clearExportTickets();
  clearAllGrants();
  selectionByConnection.clear();
  denyAllPending('locked');
  denyAllSelections('locked');
  broadcast({ type: 'agent:state-changed' });
}

function denyAllPending(reason: string): void {
  const items = pendingQueue.splice(0, pendingQueue.length);
  for (const item of items) {
    clearTimeout(item.timer);
    transport.postToAgent({ type: 'sign-response', id: item.id, ok: false, reason });
  }
  activeRequestId = null;
  closeConfirmWindow();
}

type StoredVaultState =
  | { kind: 'none' }
  | { kind: 'record'; record: VaultRecord | PreviousVaultRecord }
  | { kind: 'legacy'; raw: unknown }
  | { kind: 'invalid'; error: string };

async function readStoredVaultState(): Promise<StoredVaultState> {
  const data = await chrome.storage.local.get(VAULT_STORAGE_KEY);
  const raw = data[VAULT_STORAGE_KEY];
  if (raw === undefined) return { kind: 'none' };
  if (isLegacyVaultRecord(raw)) return { kind: 'legacy', raw };
  try {
    return { kind: 'record', record: validateStoredVaultRecord(raw) };
  } catch (error) {
    return {
      kind: 'invalid',
      error: error instanceof Error ? error.message : 'The stored key record is invalid.',
    };
  }
}

async function loadRecordForUpdate(): Promise<VaultRecord> {
  const state = await readStoredVaultState();
  if (state.kind === 'none') fail('no-vault', 'Create a vault first.');
  if (state.kind === 'legacy') {
    fail('vault-locked', 'Unlock the vault in the side panel once to finish upgrading it.');
  }
  if (state.kind === 'invalid') fail('invalid-vault', state.error);
  if (state.record.format !== VAULT_FORMAT) {
    fail('vault-locked', 'Unlock the vault in the side panel once to finish upgrading it.');
  }
  return state.record;
}

async function writeRecord(record: VaultRecord): Promise<void> {
  await chrome.storage.local.set({ [VAULT_STORAGE_KEY]: record });
}

async function openPrivateKeys(record: VaultRecord, masterKey: CryptoKey): Promise<Map<string, SigningKey>> {
  const map = new Map<string, SigningKey>();
  for (const key of record.keys) {
    let payload: PrivateKeyPayload;
    try {
      payload = await unsealPrivateKey(key.sealedPrivateKey, masterKey, record.kdf, key);
    } catch (error) {
      if (error instanceof VaultError) {
        throw new VaultError('invalid-vault', `Stored private key "${key.name}" could not be opened: ${error.message}`);
      }
      throw error;
    }
    // Passphrase-protected keys stay additionally protected by the key
    // password until a signature is requested.
    if (payload.format !== 'jwk') continue;
    try {
      map.set(key.id, await importSigningKey(key.algorithm, payload.privateJwk));
    } catch (error) {
      if (error instanceof UnsupportedKeyError) {
        throw new VaultError('invalid-vault', `A stored private key could not be loaded: ${error.message}`);
      }
      throw new VaultError('invalid-vault', 'A stored private key could not be loaded');
    }
  }
  return map;
}

async function convertLegacyKey(
  legacy: LegacyStoredKey,
  masterKey: CryptoKey,
  kdf: VaultRecord['kdf'],
): Promise<StoredKey> {
  let privateKeyFormat: PrivateKeyFormat;
  let payload: PrivateKeyPayload;
  if (legacy.privateJwk) {
    privateKeyFormat = 'jwk';
    payload = { format: 'jwk', privateJwk: legacy.privateJwk };
  } else if (legacy.encryptedOpenSsh) {
    privateKeyFormat = 'openssh-encrypted';
    payload = { format: 'openssh-encrypted', encryptedOpenSsh: legacy.encryptedOpenSsh };
  } else if (legacy.wrappedPrivateJwk) {
    privateKeyFormat = 'wrapped-jwk';
    payload = { format: 'wrapped-jwk', wrappedPrivateJwk: legacy.wrappedPrivateJwk };
  } else {
    fail('invalid-vault', 'A legacy key record has no private material.');
  }
  const sealedPrivateKey = await sealPrivateKey(payload, masterKey, kdf, {
    id: legacy.id,
    algorithm: legacy.algorithm,
    publicBlob: legacy.publicBlob,
    fingerprint: legacy.fingerprint,
    privateKeyFormat,
  });
  return {
    id: legacy.id,
    name: legacy.name,
    algorithm: legacy.algorithm,
    publicBlob: legacy.publicBlob,
    fingerprint: legacy.fingerprint,
    ...(legacy.rsaBits !== undefined ? { rsaBits: legacy.rsaBits } : {}),
    createdAt: legacy.createdAt,
    privateKeyFormat,
    sealedPrivateKey,
  };
}

async function upgradeLegacyVault(
  rawRecord: unknown,
  currentPassword: string,
  newPassword: string,
): Promise<{ record: VaultRecord; masterKey: CryptoKey }> {
  // One-time upgrade from the old record-wide ciphertext. The old payload is
  // split: settings and destinations become plaintext metadata, and each
  // private key gets its own ciphertext under the new master key.
  let legacyOpened;
  try {
    legacyOpened = await unlockLegacyVaultRecord(rawRecord, currentPassword);
  } catch (error) {
    if (error instanceof VaultError) fail(error.code, error.message);
    throw error;
  }
  let created;
  try {
    created = await createVaultRecord(newPassword);
  } catch (error) {
    if (error instanceof VaultError) fail(error.code, error.message);
    throw error;
  }
  const keys: StoredKey[] = [];
  for (const legacyKey of legacyOpened.payload.keys) {
    keys.push(await convertLegacyKey(legacyKey, created.masterKey, created.record.kdf));
  }
  const record = validateVaultRecord({
    ...created.record,
    keys,
    hostMappings: legacyOpened.payload.hostMappings,
    settings: legacyOpened.payload.settings,
  });
  return { record, masterKey: created.masterKey };
}

function getAgentStatus(): AgentStatus {
  return transport.getStatus();
}

async function getUiState(): Promise<UiState> {
  const [stored, preferences, socketPath] = await Promise.all([
    readStoredVaultState(),
    loadPreferences(),
    currentAgentSocketPath(),
  ]);
  const record = stored.kind === 'record' ? stored.record : null;
  let status: VaultState['status'];
  let vaultError: string | null = null;
  if (session) {
    status = 'unlocked';
  } else if (stored.kind === 'none') {
    status = 'none';
  } else {
    status = 'locked';
    if (stored.kind === 'invalid') vaultError = stored.error;
  }
  return {
    vault: {
      status,
      keyCount: record ? record.keys.length : 0,
      autoLockMs: AUTO_LOCK_MS,
      error: vaultError,
    },
    agent: getAgentStatus(),
    keys: record ? record.keys.map(publicInfo) : [],
    sessionGrants: grantList(),
    // Settings and destinations are plaintext metadata and remain available
    // while the private-key session is locked.
    settings: record ? sessionSettings(record) : { ...DEFAULT_AGENT_SETTINGS },
    hostMappings: record ? hostMappingViews(record) : [],
    keepassHelper: keepassHelperSettings(preferences),
    autoLockEnabled: preferences.autoLockEnabled,
    sshAgentSocketPath: socketPath,
  };
}

// --- vault RPCs -------------------------------------------------------------

async function createVault(password: string): Promise<null> {
  return withVaultGate(async () => {
    const existing = await readStoredVaultState();
    if (existing.kind !== 'none') fail('vault-exists', 'A vault already exists. Unlock it instead.');
    if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
      fail('weak-password', `Master password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
    }
    let created;
    try {
      created = await createVaultRecord(password);
    } catch (error) {
      if (error instanceof VaultError) fail(error.code, error.message);
      throw error;
    }
    await writeRecord(created.record);
    session = { masterKey: created.masterKey, signingKeys: new Map() };
    autoLockEnabled = (await loadPreferences()).autoLockEnabled;
    armAutoLock();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

async function unlockVault(password: string): Promise<null> {
  return withVaultGate(async () => {
    const stored = await readStoredVaultState();
    if (stored.kind === 'none') fail('no-vault', 'No vault exists yet. Create one first.');
    if (stored.kind === 'invalid') fail('invalid-vault', stored.error);

    let record: VaultRecord;
    let masterKey: CryptoKey;
    let migrated = false;
    if (stored.kind === 'legacy') {
      const upgraded = await upgradeLegacyVault(stored.raw, password, password);
      record = upgraded.record;
      masterKey = upgraded.masterKey;
      migrated = true;
    } else {
      let opened;
      try {
        opened = await unlockVaultRecord(stored.record, password);
      } catch (error) {
        if (error instanceof VaultError) fail(error.code, error.message);
        throw error;
      }
      record = opened.record;
      masterKey = opened.masterKey;
      migrated = opened.migrated;
    }

    const signingKeys = await openPrivateKeys(record, masterKey);
    if (migrated) await writeRecord(record);
    session = { masterKey, signingKeys };
    autoLockEnabled = (await loadPreferences()).autoLockEnabled;
    armAutoLock();
    clearAllGrants();
    broadcast({ type: 'agent:state-changed' });
    await resumeHeldUnlockRequests();
    return null;
  });
}

async function lockVault(): Promise<null> {
  return withVaultGate(async () => {
    doLock();
    return null;
  });
}

async function changeMasterPassword(currentPassword: string, newPassword: string): Promise<null> {
  return withVaultGate(async () => {
    // The side panel only offers this while locked. Rejecting an active session
    // avoids leaving it sealed with a stale master key.
    if (session) fail('vault-unlocked', 'Lock the vault before changing the master password.');
    const stored = await readStoredVaultState();
    if (stored.kind === 'none') fail('no-vault', 'No vault exists yet. Create one first.');
    if (stored.kind === 'invalid') fail('invalid-vault', stored.error);

    let changed: { record: VaultRecord; masterKey: CryptoKey };
    if (stored.kind === 'legacy') {
      try {
        validateNewMasterPassword(newPassword);
      } catch (error) {
        if (error instanceof VaultError) fail(error.code, error.message);
        throw error;
      }
      changed = await upgradeLegacyVault(stored.raw, currentPassword, newPassword);
    } else {
      try {
        changed = await changeVaultPassword(stored.record, currentPassword, newPassword);
      } catch (error) {
        if (error instanceof VaultError) fail(error.code, error.message);
        throw error;
      }
    }
    await writeRecord(changed.record);
    return null;
  });
}

async function generateKey(name: string, keyType: string, passphrase?: string): Promise<null> {
  return withVaultGate(async () => {
    const current = session;
    if (!current) fail('vault-locked', 'Unlock the vault first.');
    const record = await loadRecordForUpdate();
    const keyName = normalizeKeyName(name);
    if (record.keys.length >= MAX_KEY_COUNT) {
      fail('vault-full', `The vault can hold at most ${MAX_KEY_COUNT} keys.`);
    }
    if (keyType !== 'ed25519' && keyType !== 'ecdsa-p384' && keyType !== 'rsa-3072' && keyType !== 'rsa-4096') {
      fail('invalid-key-type', 'Choose Ed25519, ECDSA P-384, RSA 3072, or RSA 4096.');
    }
    if (passphrase !== undefined && typeof passphrase !== 'string') {
      fail('invalid-passphrase', 'Invalid key password.');
    }
    const keyPassphrase = passphrase ?? '';
    if (keyPassphrase.length > 1024) {
      fail('invalid-passphrase', 'Key password is too long.');
    }
    const material = keyType === 'ed25519'
      ? await generateEd25519Material()
      : keyType === 'ecdsa-p384'
        ? await generateEcdsaP384Material()
        : await generateRsaMaterial(keyType === 'rsa-3072' ? 3072 : 4096);
    const publicBlob = material.publicBlob;
    const fp = await fingerprint(publicBlob);
    const id = crypto.randomUUID();
    const base = {
      id,
      name: keyName,
      algorithm: material.algorithm,
      publicBlob: toBase64(publicBlob),
      fingerprint: fp,
      rsaBits: material.modulusBits,
      createdAt: Date.now(),
    };
    let payload: PrivateKeyPayload;
    let privateKeyFormat: PrivateKeyFormat;
    let signing: SigningKey | null = null;
    if (keyPassphrase.length > 0) {
      // Store the private key as an encrypted OpenSSH key, exactly like an
      // imported encrypted key, and seal that ciphertext under the master key.
      // The key passphrase is never persisted; signing asks for it again.
      const encryptedOpenSsh = await encryptOpenSshPrivateKey({
        algorithm: material.algorithm,
        privateJwk: material.privateJwk as JsonWebKey,
        publicBlob: material.publicBlob,
        comment: keyName,
      }, keyPassphrase);
      privateKeyFormat = 'openssh-encrypted';
      payload = { format: 'openssh-encrypted', encryptedOpenSsh };
    } else {
      privateKeyFormat = 'jwk';
      payload = { format: 'jwk', privateJwk: material.privateJwk };
      signing = await importSigningKey(material.algorithm, material.privateJwk);
    }
    const sealedPrivateKey = await sealPrivateKey(payload, current.masterKey, record.kdf, {
      ...base,
      privateKeyFormat,
    });
    const stored: StoredKey = { ...base, privateKeyFormat, sealedPrivateKey };
    await writeRecord({ ...record, keys: [...record.keys, stored] });
    if (signing) current.signingKeys.set(id, signing);
    touchVault();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

async function importKey(name: string, fileText: string): Promise<null> {
  return withVaultGate(async () => {
    const current = session;
    if (!current) fail('vault-locked', 'Unlock the vault first.');
    const record = await loadRecordForUpdate();
    if (typeof fileText !== 'string' || fileText.length === 0) {
      fail('import-failed', 'Paste or choose an OpenSSH private key to import.');
    }
    if (fileText.length > 1024 * 1024) fail('import-failed', 'Key file is too large.');
    if (record.keys.length >= MAX_KEY_COUNT) {
      fail('vault-full', `The vault can hold at most ${MAX_KEY_COUNT} keys.`);
    }
    const inspected = inspectOpenSshPrivateKey(fileText);
    const imported = inspected.encrypted ? null : await parseOpenSshPrivateKey(fileText);
    const algorithm = imported ? imported.algorithm : inspected.algorithm;
    const publicBlobBytes = imported ? imported.publicBlob : inspected.publicBlob;
    const publicBlob = toBase64(publicBlobBytes);
    if (record.keys.some((key) => key.publicBlob === publicBlob)) {
      fail('duplicate-key', 'That key is already in the vault.');
    }
    const keyName = normalizeKeyName(name, imported ? imported.comment : 'Imported key');
    const fp = await fingerprint(publicBlobBytes);
    const id = crypto.randomUUID();
    const base = {
      id,
      name: keyName,
      algorithm,
      publicBlob,
      fingerprint: fp,
      rsaBits: imported ? imported.modulusBits : inspected.modulusBits,
      createdAt: Date.now(),
    };
    let payload: PrivateKeyPayload;
    let privateKeyFormat: PrivateKeyFormat;
    let signing: SigningKey | null = null;
    if (inspected.encrypted) {
      privateKeyFormat = 'openssh-encrypted';
      payload = { format: 'openssh-encrypted', encryptedOpenSsh: inspected.keyText };
    } else {
      privateKeyFormat = 'jwk';
      payload = { format: 'jwk', privateJwk: imported!.privateJwk };
      signing = await importSigningKey(algorithm, imported!.privateJwk);
    }
    const sealedPrivateKey = await sealPrivateKey(payload, current.masterKey, record.kdf, {
      ...base,
      privateKeyFormat,
    });
    const stored: StoredKey = { ...base, privateKeyFormat, sealedPrivateKey };
    await writeRecord({ ...record, keys: [...record.keys, stored] });
    if (signing) current.signingKeys.set(id, signing);
    touchVault();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

async function deleteKey(id: string): Promise<null> {
  return withVaultGate(async () => {
    const record = await loadRecordForUpdate();
    const index = record.keys.findIndex((key) => key.id === id);
    if (index < 0) fail('unknown-key', 'That key is no longer in the vault.');
    const keys = record.keys.slice();
    keys.splice(index, 1);
    // Drop the key from remembered destinations, and forget destinations that
    // no longer have any keys left.
    const hostMappings = record.hostMappings
      .map((mapping) => ({ ...mapping, keyIds: mapping.keyIds.filter((keyId) => keyId !== id) }))
      .filter((mapping) => mapping.keyIds.length > 0);
    await writeRecord({ ...record, keys, hostMappings });
    clearExportTickets();
    if (session) session.signingKeys.delete(id);
    deleteGrant(id, false);
    if (pendingQueue.some((item) => item.keyId === id)) {
      denyAllPending('key-removed');
    }
    for (const selection of [...pendingSelections.values()]) {
      if (selection.candidates.some((key) => key.id === id)) {
        settleSelection(selection, []);
      }
    }
    touchVault();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

async function renameKey(id: string, name: string): Promise<null> {
  return withVaultGate(async () => {
    const record = await loadRecordForUpdate();
    const keyName = normalizeKeyName(name);
    const index = record.keys.findIndex((key) => key.id === id);
    if (index < 0) fail('unknown-key', 'That key is no longer in the vault.');
    const keys = record.keys.slice();
    keys[index] = { ...keys[index], name: keyName };
    // The key name is metadata outside the private-key ciphertext, so renaming
    // does not decrypt or re-encrypt private material.
    await writeRecord({ ...record, keys });
    clearExportTickets();
    const grant = sessionGrants.get(id);
    if (grant) grant.keyName = keyName;
    for (const item of pendingQueue) {
      if (item.keyId === id) item.keyName = keyName;
    }
    for (const selection of pendingSelections.values()) {
      const candidate = selection.candidates.find((key) => key.id === id);
      if (candidate) candidate.name = keyName;
    }
    touchVault();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

async function authorizePrivateKeyExport(
  id: string,
  masterPassword: string,
  keyPassword?: string,
): Promise<PrivateKeyExportAuthorization> {
  return withVaultGate(async () => {
    const current = session;
    if (!current) fail('vault-locked', 'Unlock the vault first.');
    const record = await loadRecordForUpdate();
    if (typeof id !== 'string' || id.length === 0) fail('unknown-key', 'That key is no longer in the vault.');
    try {
      await verifyVaultPassword(record, masterPassword);
    } catch (error) {
      if (error instanceof VaultError) fail(error.code, error.message);
      throw error;
    }
    const key = record.keys.find((item) => item.id === id);
    if (!key) fail('unknown-key', 'That key is no longer in the vault.');
    if (keyPassword !== undefined && typeof keyPassword !== 'string') {
      fail('invalid-passphrase', 'Invalid key password.');
    }
    const payload = await unsealPrivateKey(key.sealedPrivateKey, current.masterKey, record.kdf, key);
    const exported = await exportPrivateKeyOpenSsh(key, payload, keyPassword);

    // Keep one export authorization at a time; retries replace stale tickets.
    clearExportTickets();
    const token = crypto.randomUUID();
    const expiresAt = Date.now() + PRIVATE_KEY_EXPORT_TTL_MS;
    const timer = setTimeout(() => {
      const ticket = exportTickets.get(token);
      if (ticket && ticket.timer === timer) {
        ticket.keyText = '';
        exportTickets.delete(token);
      }
    }, PRIVATE_KEY_EXPORT_TTL_MS);
    exportTickets.set(token, {
      keyId: key.id,
      keyText: exported.keyText,
      encrypted: exported.encrypted,
      expiresAt,
      timer,
    });
    return { token, encrypted: exported.encrypted };
  });
}

async function confirmPrivateKeyExport(token: string): Promise<PrivateKeyExportResult> {
  return withVaultGate(async () => {
    if (!session) fail('vault-locked', 'Unlock the vault first, then start the copy again.');
    if (typeof token !== 'string' || token.length === 0) {
      fail('invalid-export-token', 'This copy request is no longer valid. Start again.');
    }
    const ticket = exportTickets.get(token);
    if (!ticket) {
      fail('invalid-export-token', 'This copy request expired or was already used. Start again.');
    }
    clearTimeout(ticket.timer);
    exportTickets.delete(token);
    if (Date.now() >= ticket.expiresAt) {
      ticket.keyText = '';
      fail('invalid-export-token', 'This copy request expired. Start again.');
    }
    const result = { keyText: ticket.keyText, encrypted: ticket.encrypted };
    ticket.keyText = '';
    return result;
  });
}

async function cancelPrivateKeyExport(token: string): Promise<null> {
  return withVaultGate(async () => {
    if (typeof token !== 'string' || token.length === 0) return null;
    const ticket = exportTickets.get(token);
    if (ticket) {
      clearTimeout(ticket.timer);
      ticket.keyText = '';
      exportTickets.delete(token);
    }
    return null;
  });
}

async function revokeSessionGrants(): Promise<null> {
  clearAllGrants();
  broadcast({ type: 'agent:state-changed' });
  return null;
}

async function updateSettings(patch: Partial<AgentSettings>): Promise<null> {
  return withVaultGate(async () => {
    const record = await loadRecordForUpdate();
    if (!isRecord(patch)) fail('invalid-settings', 'Invalid settings.');
    const next: AgentSettings = sessionSettings(record);
    if (typeof patch.alwaysConfirmSelection === 'boolean') {
      next.alwaysConfirmSelection = patch.alwaysConfirmSelection;
    }
    if (typeof patch.allowForwarding === 'boolean') {
      next.allowForwarding = patch.allowForwarding;
    }
    if (patch.unboundPolicy === 'ask' || patch.unboundPolicy === 'offer-all' || patch.unboundPolicy === 'none') {
      next.unboundPolicy = patch.unboundPolicy;
    }
    if (isTimedGrantMinutes(patch.timedGrantMinutes)) {
      next.timedGrantMinutes = patch.timedGrantMinutes;
    }
    await writeRecord({ ...record, settings: next });
    touchVault();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

async function updateHost(fingerprintValue: string, label: string): Promise<null> {
  return withVaultGate(async () => {
    const record = await loadRecordForUpdate();
    const index = record.hostMappings.findIndex((mapping) => mapping.fingerprint === fingerprintValue);
    if (index < 0) fail('unknown-host', 'That destination is not remembered.');
    const trimmed = typeof label === 'string' ? label.trim() : '';
    if (trimmed.length > 80) fail('invalid-label', 'Destination labels are limited to 80 characters.');
    const hostMappings = record.hostMappings.slice();
    const mapping = hostMappings[index];
    hostMappings[index] = {
      fingerprint: mapping.fingerprint,
      keyType: mapping.keyType,
      keyIds: mapping.keyIds,
      ...(trimmed ? { label: trimmed } : {}),
    };
    await writeRecord({ ...record, hostMappings });
    touchVault();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

async function removeHost(fingerprintValue: string): Promise<null> {
  return withVaultGate(async () => {
    const record = await loadRecordForUpdate();
    const hostMappings = record.hostMappings.filter((mapping) => mapping.fingerprint !== fingerprintValue);
    if (hostMappings.length === record.hostMappings.length) {
      fail('unknown-host', 'That destination is not remembered.');
    }
    await writeRecord({ ...record, hostMappings });
    touchVault();
    broadcast({ type: 'agent:state-changed' });
    return null;
  });
}

// --- confirmation window / approval queue --------------------------------

function pendingView(
  request: PendingSign,
  queueLength: number,
  keepassHelperId: string | null,
  timedGrantMinutes: ConfirmView['timedGrantMinutes'],
): ConfirmView {
  return {
    requestId: request.id,
    keyId: request.keyId,
    keyName: request.keyName,
    fingerprint: request.fingerprint,
    algorithm: request.algorithmLabel,
    expiresAt: request.expiresAt,
    queueLength,
    hostFingerprint: request.hostFingerprint,
    hostLabel: request.hostLabel,
    isForwarding: request.isForwarding,
    passphraseProtected: request.passphraseProtected,
    keepassHelperId,
    timedGrantMinutes,
  };
}

function notifyConfirmPage(): void {
  if (confirmWindowId != null) broadcast({ type: 'confirm:state-changed' });
}

function closeConfirmWindow(): void {
  const id = confirmWindowId;
  confirmWindowId = null;
  if (id == null) return;
  closingWindows.add(id);
  broadcast({ type: 'confirm:close' });
  chrome.windows.remove(id).catch(() => {}).finally(() => closingWindows.delete(id));
}

function removeWindowExternally(id: number): void {
  closingWindows.add(id);
  chrome.windows.remove(id).catch(() => {}).finally(() => closingWindows.delete(id));
}

function ensureConfirmWindow(): void {
  if (confirmWindowId != null) {
    notifyConfirmPage();
    return;
  }
  if (confirmOpening) return;
  confirmOpening = (async () => {
    try {
      const win = await chrome.windows.create({
        url: chrome.runtime.getURL(CONFIRM_PAGE),
        type: 'popup',
        width: 500,
        height: 680,
        focused: true,
      });
      const windowId = win?.id;
      if (windowId == null) throw new Error('confirmation window has no id');
      if (activeRequestId == null) {
        // The request was denied while the window was opening.
        removeWindowExternally(windowId);
        return;
      }
      confirmWindowId = windowId;
      notifyConfirmPage();
    } catch (error) {
      console.error('[ssh-agent] could not open confirmation window:', error instanceof Error ? error.message : error);
      denyAllPending('prompt-failed');
    } finally {
      confirmOpening = null;
    }
  })();
}

function heldUnlockKey(kind: HeldUnlockRequest['kind'], id: string): string {
  return `${kind}:${id}`;
}

function sendHeldUnlockFailure(item: HeldUnlockRequest): void {
  if (item.kind === 'list') {
    postIdentities(item.id, []);
  } else {
    transport.postToAgent({ type: 'sign-response', id: item.id, ok: false, reason: 'locked' });
  }
}

function closeUnlockWindow(): void {
  const id = unlockWindowId;
  unlockWindowId = null;
  if (id != null) removeWindowExternally(id);
}

function removeHeldUnlockRequest(key: string, respond: boolean): boolean {
  const item = heldUnlockRequests.get(key);
  if (!item) return false;
  heldUnlockRequests.delete(key);
  clearTimeout(item.timer);
  if (respond) sendHeldUnlockFailure(item);
  if (heldUnlockRequests.size === 0) closeUnlockWindow();
  return true;
}

function failAllHeldUnlockRequests(respond: boolean): void {
  const items = [...heldUnlockRequests.values()];
  heldUnlockRequests.clear();
  for (const item of items) {
    clearTimeout(item.timer);
    if (respond) sendHeldUnlockFailure(item);
  }
  closeUnlockWindow();
}

function ensureUnlockWindow(): void {
  if (unlockWindowId != null) {
    chrome.windows.update(unlockWindowId, { focused: true }).catch(() => {});
    return;
  }
  if (unlockWindowOpening) return;
  unlockWindowOpening = (async () => {
    try {
      const url = `${chrome.runtime.getURL(SIDE_PANEL_PAGE)}?unlock=1`;
      const win = await chrome.windows.create({
        url,
        type: 'popup',
        width: 420,
        height: 620,
        focused: true,
      });
      const windowId = win?.id;
      if (windowId == null) throw new Error('unlock window has no id');
      if (heldUnlockRequests.size === 0 || session) {
        removeWindowExternally(windowId);
        return;
      }
      unlockWindowId = windowId;
    } catch (error) {
      console.error('[ssh-agent] could not open unlock window:', error instanceof Error ? error.message : error);
      failAllHeldUnlockRequests(true);
    } finally {
      unlockWindowOpening = null;
    }
  })();
}

function addHeldUnlockRequest(item: Omit<HeldUnlockRequest, 'timer'>): void {
  const key = heldUnlockKey(item.kind, item.id);
  if (Date.now() >= item.deadline) {
    sendHeldUnlockFailure(item as HeldUnlockRequest);
    return;
  }
  // A duplicate id is not a second native request; fail the stale entry so it
  // cannot linger without a response and let the newest request replace it.
  if (heldUnlockRequests.has(key)) removeHeldUnlockRequest(key, true);
  const entry = {
    ...item,
    timer: null as unknown as ReturnType<typeof setTimeout>,
  } as HeldUnlockRequest;
  entry.timer = setTimeout(() => {
    if (heldUnlockRequests.get(key) !== entry) return;
    removeHeldUnlockRequest(key, true);
  }, Math.max(1, item.deadline - Date.now()));
  heldUnlockRequests.set(key, entry);
  ensureUnlockWindow();
}

async function holdLockedListRequest(
  message: AgentListRequest,
  connectionId: string,
  deadline: number,
): Promise<void> {
  const stored = await readStoredVaultState();
  if (session) {
    await handleListRequest(message, { deadline, skipLockHold: true });
    return;
  }
  if (stored.kind !== 'record' && stored.kind !== 'legacy') {
    selectionByConnection.set(connectionId, new Set());
    postIdentities(message.id, []);
    return;
  }
  addHeldUnlockRequest({
    kind: 'list',
    id: message.id,
    connectionId,
    message,
    deadline,
  });
}

async function holdLockedSignRequest(
  message: AgentSignRequest,
  connectionId: string,
  deadline: number,
  replyFailure: (reason: string) => void,
): Promise<void> {
  const stored = await readStoredVaultState();
  if (session) {
    await handleSignRequest(message, { deadline, skipLockHold: true });
    return;
  }
  if (stored.kind !== 'record' && stored.kind !== 'legacy') {
    replyFailure('locked');
    return;
  }
  addHeldUnlockRequest({
    kind: 'sign',
    id: message.id,
    connectionId,
    message,
    deadline,
  });
}

async function resumeHeldUnlockRequests(): Promise<void> {
  closeUnlockWindow();
  if (!session) return;
  const items = [...heldUnlockRequests.values()];
  heldUnlockRequests.clear();
  for (const item of items) clearTimeout(item.timer);
  for (const item of items) {
    if (Date.now() >= item.deadline) {
      sendHeldUnlockFailure(item);
      continue;
    }
    try {
      if (item.kind === 'list') {
        await handleListRequest(item.message, { deadline: item.deadline, skipLockHold: true });
      } else {
        await handleSignRequest(item.message, { deadline: item.deadline, skipLockHold: true });
      }
    } catch (error) {
      console.error('[ssh-agent] could not resume locked request:', error instanceof Error ? error.message : error);
      sendHeldUnlockFailure(item);
    }
  }
}

function cancelHeldUnlockRequest(kind: HeldUnlockRequest['kind'], id: string): void {
  removeHeldUnlockRequest(heldUnlockKey(kind, id), false);
}

function cancelHeldUnlockRequestsForConnection(connectionId: string): void {
  for (const item of [...heldUnlockRequests.values()]) {
    if (item.connectionId === connectionId) cancelHeldUnlockRequest(item.kind, item.id);
  }
}

function activateNext(): void {
  if (activeRequestId != null) {
    notifyConfirmPage();
    return;
  }
  const next = pendingQueue[0];
  if (!next) {
    activeRequestId = null;
    closeConfirmWindow();
    return;
  }
  activeRequestId = next.id;
  if (confirmWindowId != null) notifyConfirmPage();
  else ensureConfirmWindow();
}

function removePending(id: string, reason: string, sendFailure: boolean): void {
  const index = pendingQueue.findIndex((item) => item.id === id);
  if (index < 0) return;
  const [removed] = pendingQueue.splice(index, 1);
  clearTimeout(removed.timer);
  if (sendFailure) {
    transport.postToAgent({ type: 'sign-response', id, ok: false, reason });
  }
  if (activeRequestId === id) {
    activeRequestId = null;
    activateNext();
  } else {
    notifyConfirmPage();
  }
}

function expirePending(id: string): void {
  removePending(id, 'timeout', true);
}

type GrantChoice = 'none' | 'session' | { durationMs: number };

async function approveSignWork(work: SignWork, grantChoice: GrantChoice, signingKey: SigningKey): Promise<void> {
  const current = session;
  if (!current) {
    transport.postToAgent({ type: 'sign-response', id: work.id, ok: false, reason: 'locked' });
    return;
  }
  const epoch = agentEpoch;
  try {
    const signed = await signWithKey(signingKey, work.data, work.flags);
    if (session !== current) {
      // The vault was locked or replaced while signing. Never deliver a
      // signature after a lock.
      transport.postToAgent({ type: 'sign-response', id: work.id, ok: false, reason: 'locked' });
      return;
    }
    if (agentEpoch !== epoch) {
      // The native agent exited and may have been replaced while the signature
      // was being produced. The old request is gone; do not deliver to a new
      // agent instance or create a grant from this stale approval.
      return;
    }
    const response: ExtensionSignResponse = {
      type: 'sign-response',
      id: work.id,
      ok: true,
      signature: toBase64(signed.signatureBlob),
      algorithm: signed.algorithm,
    };
    if (!transport.postToAgent(response)) return;
    touchVault();
    if (grantChoice !== 'none' && !grantIsActive(work.keyId)) {
      // Native-client does not expose a trustworthy local process identity.
      // A reusable grant therefore applies to this key for any local
      // application, until lock/revoke/restart (session) or until its deadline
      // (timed). For password-protected keys, retain the already-decrypted
      // signing key only for as long as this grant exists.
      const cachedKey = work.passphraseProtected ? signingKey : undefined;
      if (grantChoice === 'session') {
        setGrant(work.keyId, work.keyName, undefined, cachedKey);
      } else {
        setGrant(work.keyId, work.keyName, grantChoice.durationMs, cachedKey);
      }
      broadcast({ type: 'agent:state-changed' });
    }
  } catch (error) {
    console.error('[ssh-agent] signing failed:', error instanceof Error ? error.message : error);
    transport.postToAgent({ type: 'sign-response', id: work.id, ok: false, reason: 'sign-failed' });
  }
}

async function getConfirmState(): Promise<ConfirmView | null> {
  if (activeRequestId == null) return null;
  const request = pendingQueue.find((item) => item.id === activeRequestId);
  if (!request) return null;
  const [preferences, stored] = await Promise.all([
    loadPreferences(),
    readStoredVaultState(),
  ]);
  const helper = keepassHelperSettings(preferences);
  const timedGrantMinutes = stored.kind === 'record'
    ? sessionSettings(stored.record).timedGrantMinutes
    : DEFAULT_AGENT_SETTINGS.timedGrantMinutes;
  return pendingView(
    request,
    pendingQueue.length,
    helper.effectiveId,
    timedGrantMinutes,
  );
}

async function unlockKeyForSign(
  current: UnlockedSession,
  record: VaultRecord,
  work: SignWork,
  keyPassword: string | undefined,
): Promise<SigningKey> {
  const key = record.keys.find((item) => item.id === work.keyId);
  if (!key) fail('unknown-key', 'That key is no longer in the vault.');
  if (key.privateKeyFormat === 'jwk') {
    fail('invalid-request', 'That key does not require a password.');
  }
  if (typeof keyPassword !== 'string' || keyPassword.length === 0) {
    fail('passphrase-required', 'Enter the key password.');
  }
  if (keyPassword.length > 1024) {
    fail('wrong-passphrase', 'Wrong key password.');
  }
  const payload = await unsealPrivateKey(key.sealedPrivateKey, current.masterKey, record.kdf, key);
  let privateJwk: JsonWebKey;
  let derived: Uint8Array;
  if (payload.format === 'openssh-encrypted') {
    let imported;
    try {
      imported = await parseOpenSshPrivateKey(payload.encryptedOpenSsh, keyPassword);
    } catch (error) {
      if (error instanceof OpenSshImportError) {
        if (error.code === 'passphrase-required') fail('passphrase-required', 'Enter the key password.');
        fail('wrong-passphrase', 'Wrong key password.');
      }
      throw error;
    }
    if (imported.algorithm !== key.algorithm) {
      fail('invalid-vault', 'The decrypted private key does not match its public key.');
    }
    privateJwk = imported.privateJwk;
    derived = imported.publicBlob;
  } else if (payload.format === 'wrapped-jwk') {
    try {
      privateJwk = await unwrapPrivateJwk(payload.wrappedPrivateJwk, keyPassword);
    } catch (error) {
      if (error instanceof VaultError) fail(error.code, error.message);
      throw error;
    }
    try {
      derived = publicBlobFromJwk(key.algorithm, privateJwk);
    } catch {
      fail('invalid-vault', 'The unwrapped private key is invalid.');
    }
  } else {
    fail('invalid-request', 'That key does not require a password.');
  }
  if (toBase64(derived) !== key.publicBlob) {
    fail('invalid-vault', 'The decrypted private key does not match its public key.');
  }
  try {
    return await importSigningKey(key.algorithm, privateJwk);
  } catch (error) {
    if (error instanceof UnsupportedKeyError) fail('invalid-vault', error.message);
    throw error;
  }
}

async function decide(requestId: string, decision: ConfirmDecision, keyPassword?: string, grantDurationMinutes?: unknown): Promise<null> {
  if (activeRequestId !== requestId) {
    fail('inactive-request', 'This request is no longer waiting for approval.');
  }
  const index = pendingQueue.findIndex((item) => item.id === requestId);
  if (index < 0) fail('inactive-request', 'This request is no longer waiting for approval.');
  if (decision !== 'allow-once' && decision !== 'allow-session' && decision !== 'allow-timed' && decision !== 'reject') {
    fail('invalid-decision', 'Unknown approval choice.');
  }
  let timedGrantMs: number | undefined;
  if (decision === 'allow-timed') {
    if (!isTimedGrantMinutes(grantDurationMinutes)) {
      fail('invalid-duration', 'Choose a valid approval duration.');
    }
    timedGrantMs = grantDurationMinutes * 60_000;
  }
  const request = pendingQueue[index];
  if (decision === 'reject') {
    pendingQueue.splice(index, 1);
    clearTimeout(request.timer);
    transport.postToAgent({ type: 'sign-response', id: request.id, ok: false, reason: 'rejected' });
    activeRequestId = null;
    activateNext();
    return null;
  }
  const current = session;
  if (!current) fail('vault-locked', 'Unlock the vault first.');
  let signingKey: SigningKey | undefined;
  if (request.passphraseProtected) {
    // Unwrap for this signature. The password itself is never stored; reusable
    // approvals cache only the decrypted signing key until the grant ends.
    // Wrong passwords leave the request pending for retry.
    const record = await loadRecordForUpdate();
    signingKey = await unlockKeyForSign(current, record, request, keyPassword);
    if (session !== current || activeRequestId !== requestId || !pendingQueue.includes(request)) {
      fail('inactive-request', 'This request is no longer waiting for approval.');
    }
  } else {
    signingKey = current.signingKeys.get(request.keyId);
    if (!signingKey) fail('unknown-key', 'That key is no longer in the vault.');
  }
  // Re-find the request after the async unwrap: it may have timed out or been
  // cancelled while the password was being checked.
  const currentIndex = pendingQueue.findIndex((item) => item.id === requestId);
  if (currentIndex < 0 || activeRequestId !== requestId) {
    fail('inactive-request', 'This request is no longer waiting for approval.');
  }
  pendingQueue.splice(currentIndex, 1);
  clearTimeout(request.timer);
  const grantChoice: GrantChoice = decision === 'allow-session'
    ? 'session'
    : decision === 'allow-timed'
      ? { durationMs: timedGrantMs as number }
      : 'none';
  await approveSignWork(request, grantChoice, signingKey);
  // Keep activeRequestId occupied while signing; if lock/window-close cleared
  // it, activateNext still does the right thing for whatever remains queued.
  activeRequestId = null;
  activateNext();
  return null;
}

// --- destination selection --------------------------------------------------

const CONNECTION_PATTERN = /^[a-f0-9]{8,64}$/;

function selectionCandidateView(key: StoredKey): SelectionCandidate {
  return {
    id: key.id,
    name: key.name,
    algorithm: key.algorithm,
    fingerprint: key.fingerprint,
    createdAt: key.createdAt,
    ...(key.rsaBits ? { rsaBits: key.rsaBits } : {}),
  };
}

function selectionView(selection: PendingSelection): SelectionView {
  return {
    requestId: selection.id,
    hostLabel: selection.hostLabel,
    hostFingerprint: selection.host ? selection.host.fingerprint : null,
    hostKeyType: selection.host ? selection.host.keyType : null,
    isForwarding: selection.host ? selection.host.isForwarding : false,
    unbound: selection.host === null,
    firstContact: selection.firstContact,
    warning: selection.warning,
    candidates: selection.candidates.map(selectionCandidateView),
    selectedIds: selection.defaultSelectedIds.slice(),
    rememberDefault: selection.rememberDefault,
    expiresAt: selection.expiresAt,
  };
}

function identitiesFor(keys: StoredKey[]): IdentityKey[] {
  return keys.map((key) => ({ blob: key.publicBlob, comment: key.name }));
}

// Completes a selection exactly once. An empty list is also the cancellation
// answer: the native agent's pending list request resolves and the client sees
// no identities.
function settleSelection(selection: PendingSelection, keys: StoredKey[]): void {
  if (selection.settled) return;
  selection.settled = true;
  clearTimeout(selection.timer);
  pendingSelections.delete(selection.id);
  if (selection.windowId != null) {
    const windowId = selection.windowId;
    selection.windowId = null;
    selectionWindows.delete(windowId);
    removeWindowExternally(windowId);
  }
  selectionByConnection.set(selection.connectionId, new Set(keys.map((key) => key.id)));
  postIdentities(selection.id, identitiesFor(keys));
  broadcast({ type: 'select:close', requestId: selection.id });
}

function denyAllSelections(reason: string): void {
  for (const selection of [...pendingSelections.values()]) {
    void reason;
    settleSelection(selection, []);
  }
}

function openSelectionWindow(selection: PendingSelection): void {
  if (selection.opening) return;
  selection.opening = (async () => {
    try {
      const url = `${chrome.runtime.getURL(SELECT_PAGE)}?request=${encodeURIComponent(selection.id)}`;
      const win = await chrome.windows.create({
        url,
        type: 'popup',
        width: 520,
        height: 720,
        focused: true,
      });
      const windowId = win?.id;
      if (windowId == null) throw new Error('selection window has no id');
      if (selection.settled) {
        removeWindowExternally(windowId);
        return;
      }
      selection.windowId = windowId;
      selectionWindows.set(windowId, selection.id);
    } catch (error) {
      console.error('[ssh-agent] could not open destination prompt:', error instanceof Error ? error.message : error);
      settleSelection(selection, []);
    } finally {
      selection.opening = null;
    }
  })();
}

function beginSelection(
  id: string,
  connectionId: string,
  host: VerifiedHost | null,
  candidates: StoredKey[],
  mapping: HostMapping | undefined,
  deadline: number,
): void {
  // A connection only gets one prompt; a stale one is denied first, and any
  // previous key selection is suspended until the new prompt is answered.
  for (const existing of [...pendingSelections.values()]) {
    if (existing.connectionId === connectionId) settleSelection(existing, []);
  }
  selectionByConnection.set(connectionId, new Set());

  const selection: PendingSelection = {
    id,
    connectionId,
    host,
    hostLabel: mapping?.label ?? null,
    candidates,
    // Remembered destinations preselect their remembered keys, but every
    // unlocked key stays available so the selection can be adjusted. A new
    // destination or an unidentified client starts with nothing selected.
    defaultSelectedIds: mapping
      ? candidates.filter((key) => mapping.keyIds.includes(key.id)).map((key) => key.id)
      : [],
    firstContact: !mapping,
    warning: !host
      ? 'This SSH client did not identify a verified destination. Any local process running as you can connect to the agent socket this way. Choose only the keys this client should be allowed to use.'
      : host.isForwarding
        ? 'This is a forwarded agent connection. The server at the far end of the SSH chain chooses what to sign, so allow keys only if you trust it.'
        : null,
    rememberDefault: false,
    expiresAt: deadline,
    timer: setTimeout(() => {
      const pending = pendingSelections.get(id);
      if (pending && !pending.settled) settleSelection(pending, []);
    }, Math.max(0, deadline - Date.now())),
    windowId: null,
    opening: null,
    settled: false,
  };
  pendingSelections.set(selection.id, selection);
  openSelectionWindow(selection);
}

async function rememberSelection(selection: PendingSelection, keys: StoredKey[]): Promise<void> {
  const host = selection.host;
  if (!host) return;
  await withVaultGate(async () => {
    if (!session) fail('vault-locked', 'Unlock the vault first.');
    const record = await loadRecordForUpdate();
    const hostMappings = record.hostMappings.slice();
    const index = hostMappings.findIndex((mapping) => mapping.fingerprint === host.fingerprint);
    if (index >= 0) {
      hostMappings[index] = { ...hostMappings[index], keyIds: keys.map((key) => key.id) };
    } else {
      if (hostMappings.length >= MAX_HOST_MAPPINGS) {
        fail('vault-full', `The vault can remember at most ${MAX_HOST_MAPPINGS} destinations.`);
      }
      const mapping: HostMapping = {
        fingerprint: host.fingerprint,
        keyType: host.keyType,
        ...(selection.hostLabel ? { label: selection.hostLabel } : {}),
        keyIds: keys.map((key) => key.id),
      };
      hostMappings.push(mapping);
    }
    await writeRecord({ ...record, hostMappings });
    touchVault();
    broadcast({ type: 'agent:state-changed' });
  });
}

async function getSelectionState(requestId: string): Promise<SelectionView | null> {
  const selection = pendingSelections.get(requestId);
  if (!selection || selection.settled) return null;
  return selectionView(selection);
}

async function decideSelection(requestId: string, keyIds: string[], remember: boolean): Promise<null> {
  const selection = pendingSelections.get(requestId);
  if (!selection || selection.settled) {
    fail('inactive-request', 'This destination prompt is no longer open.');
  }
  if (!Array.isArray(keyIds)) {
    fail('invalid-selection', 'Invalid key selection.');
  }
  const chosen: StoredKey[] = [];
  const seen = new Set<string>();
  for (const id of keyIds) {
    if (typeof id !== 'string' || seen.has(id)) continue;
    seen.add(id);
    const candidate = selection.candidates.find((key) => key.id === id);
    if (!candidate) {
      fail('invalid-selection', 'That key is not offered for this destination.');
    }
    chosen.push(candidate);
  }
  if (chosen.length === 0) {
    // Deny is expressed as an empty selection: no keys are advertised.
    settleSelection(selection, []);
    return null;
  }
  if (remember === true && selection.host) {
    await rememberSelection(selection, chosen);
  }
  settleSelection(selection, chosen);
  return null;
}

// --- agent request handling ------------------------------------------------

const ID_PATTERN = /^[a-f0-9]{32}$/;

interface AgentRequestOptions {
  deadline?: number;
  skipLockHold?: boolean;
}

async function handleListRequest(message: AgentListRequest, options: AgentRequestOptions = {}): Promise<void> {
  if (typeof message.id !== 'string' || !ID_PATTERN.test(message.id)) return;
  const connectionId = typeof message.connectionId === 'string' ? message.connectionId : '';
  if (!CONNECTION_PATTERN.test(connectionId)) {
    postIdentities(message.id, []);
    return;
  }
  const deadline = options.deadline ?? Date.now() + SELECT_TIMEOUT_MS;
  const current = session;
  if (!current) {
    if (options.skipLockHold) {
      selectionByConnection.set(connectionId, new Set());
      postIdentities(message.id, []);
      return;
    }
    await holdLockedListRequest(message, connectionId, deadline);
    return;
  }
  if (Date.now() >= deadline) {
    selectionByConnection.set(connectionId, new Set());
    postIdentities(message.id, []);
    return;
  }

  const host = await resolveHost(message.host);
  if (session !== current) {
    selectionByConnection.set(connectionId, new Set());
    postIdentities(message.id, []);
    return;
  }
  const stored = await readStoredVaultState();
  if (stored.kind !== 'record') {
    selectionByConnection.set(connectionId, new Set());
    postIdentities(message.id, []);
    return;
  }
  const record = stored.record;
  const settings = sessionSettings(record);
  const available = record.keys;

  // A forwarded connection reaches a server chosen by the far end of the
  // chain, not by this user. Refuse unless forwarding was explicitly allowed.
  if (host && host.isForwarding && !settings.allowForwarding) {
    selectionByConnection.set(connectionId, new Set());
    postIdentities(message.id, []);
    return;
  }

  if (!host) {
    // No verified destination: SSH clients that omit session-bind, non-OpenSSH
    // clients, or a failed host key signature check. The policy decides
    // whether to ask, offer every key, or offer none.
    if (settings.unboundPolicy === 'none' || available.length === 0) {
      selectionByConnection.set(connectionId, new Set());
      postIdentities(message.id, []);
      return;
    }
    if (settings.unboundPolicy === 'offer-all') {
      // Every key is offered without a picker. Do not record a per-connection
      // selection, so switching the policy back to "ask" requires a fresh
      // user choice on this socket.
      selectionByConnection.set(connectionId, new Set());
      postIdentities(message.id, identitiesFor(available));
      return;
    }
    if (Date.now() >= deadline) {
      selectionByConnection.set(connectionId, new Set());
      postIdentities(message.id, []);
      return;
    }
    beginSelection(message.id, connectionId, null, available.slice(), undefined, deadline);
    return;
  }

  const mapping = mappingFor(record, host);
  const candidates = available.slice();

  if (!settings.alwaysConfirmSelection && mapping) {
    // Known destination and confirmation turned off: advertise only the keys
    // the user remembered for it.
    const remembered = candidates.filter((key) => mapping.keyIds.includes(key.id));
    selectionByConnection.set(connectionId, new Set(remembered.map((key) => key.id)));
    postIdentities(message.id, identitiesFor(remembered));
    return;
  }

  if (candidates.length === 0) {
    selectionByConnection.set(connectionId, new Set());
    postIdentities(message.id, []);
    return;
  }

  if (Date.now() >= deadline) {
    selectionByConnection.set(connectionId, new Set());
    postIdentities(message.id, []);
    return;
  }
  beginSelection(message.id, connectionId, host, candidates, mapping, deadline);
}

async function handleSignRequest(message: AgentSignRequest, options: AgentRequestOptions = {}): Promise<void> {
  if (typeof message.id !== 'string' || !ID_PATTERN.test(message.id)) return;
  const replyFailure = (reason: string): void => {
    transport.postToAgent({ type: 'sign-response', id: message.id, ok: false, reason });
  };
  const deadline = options.deadline ?? Date.now() + SIGN_TIMEOUT_MS;

  if (
    typeof message.keyBlob !== 'string' || typeof message.data !== 'string' ||
    typeof message.flags !== 'number' || !Number.isInteger(message.flags) ||
    message.flags < 0 || message.flags > 0xffffffff
  ) {
    replyFailure('invalid-request');
    return;
  }
  let keyBlobBytes: Uint8Array;
  let data: Uint8Array;
  try {
    keyBlobBytes = fromBase64(message.keyBlob);
    data = fromBase64(message.data);
  } catch {
    replyFailure('invalid-request');
    return;
  }
  if (keyBlobBytes.length === 0 || keyBlobBytes.length > 16 * 1024 || data.length === 0 || data.length > 64 * 1024) {
    replyFailure('invalid-request');
    return;
  }
  // Re-encode to canonical base64 before comparing with stored public blobs.
  const keyBlob = toBase64(keyBlobBytes);
  const connectionId = typeof message.connectionId === 'string' ? message.connectionId : '';
  const current = session;
  if (!current) {
    if (options.skipLockHold) {
      replyFailure('locked');
      return;
    }
    await holdLockedSignRequest(message, connectionId, deadline, replyFailure);
    return;
  }

  const host = await resolveHost(message.host);
  if (session !== current) {
    replyFailure('locked');
    return;
  }
  const stored = await readStoredVaultState();
  if (stored.kind !== 'record') {
    replyFailure('locked');
    return;
  }
  const record = stored.record;
  const settings = sessionSettings(record);

  // Destination policy is enforced again here, not only when identities were
  // listed: a client can request a signature without listing first.
  if (host && host.isForwarding && !settings.allowForwarding) {
    replyFailure('forwarding-denied');
    return;
  }
  if (!host && settings.unboundPolicy === 'none') {
    replyFailure('unbound-denied');
    return;
  }

  const key = record.keys.find((item) => item.publicBlob === keyBlob);
  if (!key) {
    replyFailure('unknown-key');
    return;
  }

  const selected = CONNECTION_PATTERN.test(connectionId)
    ? selectionByConnection.get(connectionId)
    : undefined;

  let hostLabel: string | null = null;
  if (host) {
    const mapping = mappingFor(record, host);
    hostLabel = mapping?.label ?? null;
    if (!selected || !selected.has(key.id)) {
      // The picker (or the quiet remembered-destination path) must have chosen
      // this key for this connection. A sign request without a listing is
      // refused just like a key the user did not select.
      replyFailure('not-selected');
      return;
    }
  } else if (settings.unboundPolicy === 'offer-all') {
    // The policy offers every key on unbound connections; normal signature
    // confirmation still applies below.
  } else if (!selected || !selected.has(key.id)) {
    // Unbound connections set to "ask" must choose a key for this socket first.
    replyFailure('not-selected');
    return;
  }

  let algorithmLabel: string;
  try {
    algorithmLabel = signatureAlgorithmFor(key.algorithm, message.flags);
  } catch {
    replyFailure('unsupported-flags');
    return;
  }
  const work: SignWork = {
    id: message.id,
    connectionId,
    keyId: key.id,
    keyName: key.name,
    fingerprint: key.fingerprint,
    algorithmLabel,
    flags: message.flags,
    data,
    hostFingerprint: host ? host.fingerprint : null,
    hostLabel,
    isForwarding: host ? host.isForwarding : false,
    passphraseProtected: keyRequiresPassphrase(key),
  };

  if (grantIsActive(key.id)) {
    // An active grant skips the prompt until its deadline (timed) or
    // lock/revoke/restart (session). Unprotected keys use the session key;
    // password-protected keys use the signing key cached for this grant.
    const signingKey = work.passphraseProtected
      ? grantSigningKeys.get(key.id)
      : current.signingKeys.get(key.id);
    if (signingKey) {
      await approveSignWork(work, 'none', signingKey);
      return;
    }
    if (work.passphraseProtected) {
      // The grant has no usable cached key. Drop it and fall through to the
      // normal password confirmation rather than refusing the request.
      deleteGrant(key.id, true);
    } else {
      replyFailure('unknown-key');
      return;
    }
  }

  const remaining = deadline - Date.now();
  if (remaining <= 0) {
    replyFailure('timeout');
    return;
  }
  const timer = setTimeout(() => expirePending(message.id), remaining);
  const pending: PendingSign = {
    ...work,
    receivedAt: deadline - SIGN_TIMEOUT_MS,
    expiresAt: deadline,
    timer,
  };
  pendingQueue.push(pending);
  activateNext();
}

async function handleAgentMessage(message: AgentToExtension): Promise<void> {
  switch (message.type) {
    case 'list-request':
      await handleListRequest(message);
      break;
    case 'sign-request':
      await handleSignRequest(message);
      break;
    case 'cancelled': {
      if (typeof message.id === 'string' && ID_PATTERN.test(message.id)) {
        removePending(message.id, 'cancelled', false);
        cancelHeldUnlockRequest('sign', message.id);
      }
      break;
    }
    case 'selection-cancelled': {
      // The agent stopped waiting: the client disconnected or its own timeout
      // fired. Close the prompt; the agent no longer wants an answer.
      if (typeof message.id === 'string' && ID_PATTERN.test(message.id)) {
        cancelHeldUnlockRequest('list', message.id);
      }
      const selection = typeof message.id === 'string' ? pendingSelections.get(message.id) : undefined;
      if (selection) settleSelection(selection, []);
      break;
    }
    case 'connection-closed': {
      if (typeof message.connectionId === 'string') {
        cancelHeldUnlockRequestsForConnection(message.connectionId);
        selectionByConnection.delete(message.connectionId);
        for (const selection of [...pendingSelections.values()]) {
          if (selection.connectionId === message.connectionId) settleSelection(selection, []);
        }
      }
      break;
    }
    default:
      break;
  }
}

function handleAgentDown(_reason: string): void {
  // The agent is gone, so there is nowhere to send signatures. Drop pending
  // prompts and temporary grants; the vault itself stays unlocked.
  agentEpoch++;
  pendingQueue.splice(0, pendingQueue.length).forEach((item) => clearTimeout(item.timer));
  activeRequestId = null;
  clearAllGrants();
  failAllHeldUnlockRequests(false);
  selectionByConnection.clear();
  denyAllSelections('agent-down');
  closeConfirmWindow();
}

// --- RPC dispatch ----------------------------------------------------------

async function handleUiRpc(message: RpcRequest): Promise<unknown> {
  switch (message.type) {
    case 'ui:get-state':
      return getUiState();
    case 'vault:create':
      return createVault(message.password);
    case 'vault:unlock':
      return unlockVault(message.password);
    case 'vault:lock':
      return lockVault();
    case 'vault:change-password':
      return changeMasterPassword(message.currentPassword, message.newPassword);
    case 'key:generate':
      return generateKey(message.name, message.keyType, message.passphrase);
    case 'key:import':
      return importKey(message.name, message.fileText);
    case 'key:delete':
      return deleteKey(message.id);
    case 'key:rename':
      return renameKey(message.id, message.name);
    case 'key:authorize-export':
      return authorizePrivateKeyExport(message.id, message.masterPassword, message.keyPassword);
    case 'key:confirm-export':
      return confirmPrivateKeyExport(message.token);
    case 'key:cancel-export':
      return cancelPrivateKeyExport(message.token);
    case 'ui:revoke-session-grants':
      return revokeSessionGrants();
    case 'ui:update-settings':
      return updateSettings(message.settings);
    case 'ui:update-host':
      return updateHost(message.fingerprint, message.label);
    case 'ui:remove-host':
      return removeHost(message.fingerprint);
    case 'ui:update-keepass-settings':
      return updateKeepassSettings(message.extensionId);
    case 'ui:update-auto-lock':
      return updateAutoLock(message.enabled);
    case 'ui:update-agent-socket-path':
      return updateAgentSocketPath(message.path);
    case 'ui:generate-agent-socket-path':
      return generateNewAgentSocketPath();
    case 'backup:export':
      return exportBackup(message.masterPassword);
    case 'backup:import':
      return importBackup(message.password, message.fileText);
    case 'ui:reconnect':
      void transport.start();
      return null;
    default:
      fail('unknown-request', 'Unknown request.');
  }
}

async function handleConfirmRpc(message: RpcRequest): Promise<unknown> {
  switch (message.type) {
    case 'confirm:get-state':
      return getConfirmState();
    case 'confirm:decide':
      return decide(message.requestId, message.decision, message.keyPassword, message.grantDurationMinutes);
    default:
      fail('unknown-request', 'Unknown confirmation request.');
  }
}

async function handleSelectRpc(message: RpcRequest): Promise<unknown> {
  switch (message.type) {
    case 'select:get-state':
      return getSelectionState(message.requestId);
    case 'select:decide':
      return decideSelection(message.requestId, message.keyIds, message.remember);
    default:
      fail('unknown-request', 'Unknown destination request.');
  }
}

function sendRpcResponse(sendResponse: (response: RpcResponse) => void, run: () => Promise<unknown>): void {
  run().then(
    (data) => sendResponse({ ok: true, data }),
    (error) => sendResponse({ ok: false, error: rpcError(error) }),
  );
}

// --- Chrome event wiring ---------------------------------------------------

chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (!isRecord(message) || typeof message.type !== 'string') return;
  const type = message.type;
  if (!isExtensionPage(sender)) return;
  if (type.startsWith('confirm:')) {
    if (!isConfirmPage(sender)) return;
    sendRpcResponse(sendResponse, () => handleConfirmRpc(message as unknown as RpcRequest));
    return true;
  }
  if (type.startsWith('select:')) {
    if (!isSelectPage(sender)) return;
    sendRpcResponse(sendResponse, () => handleSelectRpc(message as unknown as RpcRequest));
    return true;
  }
  if (type === 'backup:export' || type === 'backup:import') {
    // Full backup export/restore is only available from the options page.
    if (!isOptionsPage(sender)) return;
    sendRpcResponse(sendResponse, () => handleUiRpc(message as unknown as RpcRequest));
    return true;
  }
  if (
    type === 'key:authorize-export' ||
    type === 'key:confirm-export' ||
    type === 'key:cancel-export'
  ) {
    // Private-key export is only available to the side panel dialog.
    if (!isSidePanelPage(sender)) return;
    sendRpcResponse(sendResponse, () => handleUiRpc(message as unknown as RpcRequest));
    return true;
  }
  if (type === 'vault:change-password') {
    // Master-password changes are only available from the side panel.
    if (!isSidePanelPage(sender)) return;
    sendRpcResponse(sendResponse, () => handleUiRpc(message as unknown as RpcRequest));
    return true;
  }
  if (type === 'ui:update-auto-lock') {
    // Vault auto-lock is configured only from the options page.
    if (!isOptionsPage(sender)) return;
    sendRpcResponse(sendResponse, () => handleUiRpc(message as unknown as RpcRequest));
    return true;
  }
  if (type === 'ui:update-agent-socket-path' || type === 'ui:generate-agent-socket-path') {
    // The socket path is configured only from the options page.
    if (!isOptionsPage(sender)) return;
    sendRpcResponse(sendResponse, () => handleUiRpc(message as unknown as RpcRequest));
    return true;
  }
  if (type.startsWith('ui:') || type.startsWith('vault:') || type.startsWith('key:')) {
    sendRpcResponse(sendResponse, () => handleUiRpc(message as unknown as RpcRequest));
    return true;
  }
  // Ignore push notifications and unknown messages.
});

chrome.windows.onRemoved.addListener((windowId) => {
  if (closingWindows.delete(windowId)) return;
  if (unlockWindowId === windowId) {
    unlockWindowId = null;
    // Closing the unlock prompt refuses all requests waiting for it. A later
    // new request may open a fresh prompt, but this closure must not loop.
    failAllHeldUnlockRequests(true);
    return;
  }
  const selectionId = selectionWindows.get(windowId);
  if (selectionId) {
    selectionWindows.delete(windowId);
    const selection = pendingSelections.get(selectionId);
    if (selection) {
      selection.windowId = null;
      // Closing the prompt without choosing denies the destination (no keys),
      // the same as pressing Deny.
      settleSelection(selection, []);
    }
    return;
  }
  if (confirmWindowId === windowId) {
    confirmWindowId = null;
    // Closing the prompt without choosing denies every waiting request; we do
    // not immediately open another window after a user-initiated close.
    if (activeRequestId != null) denyAllPending('window-closed');
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === RECONNECT_ALARM) void transport.start();
});

chrome.runtime.onStartup.addListener(() => {
  void transport.start();
});

chrome.runtime.onInstalled.addListener(() => {
  void configureChrome();
  void transport.start();
});

async function configureChrome(): Promise<void> {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (error) {
    console.warn('[ssh-agent] side panel behavior could not be set:', error instanceof Error ? error.message : error);
  }
}

async function initialize(): Promise<void> {
  await configureChrome();
  await chrome.storage.local.remove('keepassQueries');
  autoLockEnabled = (await loadPreferences()).autoLockEnabled;
  agentSocketPath = await withPreferencesGate(ensureAgentSocketPath);
  await transport.start();
}

void initialize();
