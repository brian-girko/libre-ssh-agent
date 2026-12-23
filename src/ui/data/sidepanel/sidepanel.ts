// Side panel UI. It performs no cryptography: every vault operation is an RPC
// to the service worker. Exported private-key text transits memory only long
// enough to write the clipboard and is never persisted or rendered.

import type {
  AgentStatus,
  PrivateKeyExportAuthorization,
  PrivateKeyExportResult,
  DecryptedKeyInfo,
  PublicKeyInfo,
  RpcRequest,
  RpcResponse,
  UiState,
} from '../../../shared/protocol';
import { buildKeepassAutomationKey } from '../../../shared/keepass';
import { MIN_MASTER_PASSWORD_LENGTH } from '../../../shared/password-policy';
import {
  isKeePassHelperAvailable,
  requestKeePassPassword,
} from '../../keepass-helper';
import { setAccessKeyLabel } from '../../access-key';

function byId<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing element #${id}`);
  return element as T;
}

const unlockMode = new URLSearchParams(window.location.search).get('unlock') === '1';
if (unlockMode) {
  document.body.classList.add('unlock-mode');
  document.title = 'Unlock Libre SSH Agent';
}

async function rpc<T>(request: RpcRequest): Promise<T> {
  let response: RpcResponse<T> | undefined;
  try {
    response = (await chrome.runtime.sendMessage(request)) as RpcResponse<T> | undefined;
  } catch {
    throw new Error('The extension worker is not reachable. Try reopening the side panel.');
  }
  if (!response) throw new Error('The extension worker did not respond.');
  if (!response.ok) {
    const error = new Error(response.error.message);
    (error as Error & { code?: string }).code = response.error.code;
    throw error;
  }
  return response.data;
}

const headerStatus = byId('header-status');
const liveStatus = byId('live-status');
const vaultErrorBanner = byId('vault-error-banner');
const settingsButton = byId<HTMLButtonElement>('settings-button');
const lockButton = byId<HTMLButtonElement>('lock-button');
const autoLockNote = byId('auto-lock-note');

const screenNone = byId('screen-none');
const screenLocked = byId('screen-locked');
const screenUnlocked = byId('screen-unlocked');

const createForm = byId<HTMLFormElement>('create-form');
const createPassword = byId<HTMLInputElement>('create-password');
const createConfirm = byId<HTMLInputElement>('create-confirm');
const createError = byId('create-error');
const createSubmit = byId<HTMLButtonElement>('create-submit');
const createKeepassRead = byId<HTMLButtonElement>('create-keepass-read');
const createKeepassError = byId('create-keepass-error');

const unlockForm = byId<HTMLFormElement>('unlock-form');
const unlockPassword = byId<HTMLInputElement>('unlock-password');
const unlockError = byId('unlock-error');
const unlockSubmit = byId<HTMLButtonElement>('unlock-submit');
const unlockKeepassRead = byId<HTMLButtonElement>('unlock-keepass-read');
const unlockKeepassError = byId('unlock-keepass-error');
const unlockSuccess = byId('unlock-success');
const unlockRequestNotice = byId('unlock-request-notice');
const unlockLede = byId('unlock-lede');
const lockedUnlockView = byId('locked-unlock-view');
const lockedChangeView = byId('locked-change-view');
const changePasswordOpen = byId<HTMLButtonElement>('change-password-open');
const changePasswordForm = byId<HTMLFormElement>('change-password-form');
const changePasswordCurrent = byId<HTMLInputElement>('change-password-current');
const changePasswordNew = byId<HTMLInputElement>('change-password-new');
const changePasswordConfirm = byId<HTMLInputElement>('change-password-confirm');
const changePasswordError = byId('change-password-error');
const changePasswordSubmit = byId<HTMLButtonElement>('change-password-submit');
const changePasswordCancel = byId<HTMLButtonElement>('change-password-cancel');

const agentToggle = byId<HTMLElement>('agent-toggle');
const agentBadge = byId('agent-badge');
const agentSummary = byId('agent-summary');
const agentOnline = byId('agent-online');
const agentOffline = byId('agent-offline');
const agentError = byId('agent-error');
const agentSocketPath = byId('agent-socket-path');
const copyEnvButton = byId<HTMLButtonElement>('copy-env-button');
const identityAgentSnippet = byId('identity-agent-snippet');
const copyIdentityAgentButton = byId<HTMLButtonElement>('copy-identity-agent-button');
const reconnectButton = byId<HTMLButtonElement>('reconnect-button');

const grantsCard = byId('grants-card');
const grantsList = byId<HTMLUListElement>('grants-list');
const revokeGrantsButton = byId<HTMLButtonElement>('revoke-grants-button');

const keysList = byId<HTMLUListElement>('keys-list');
const keysEmpty = byId('keys-empty');
const keyCount = byId('key-count');

const generateToggle = byId<HTMLButtonElement>('generate-toggle');
const generatePanel = byId<HTMLElement>('generate-panel');
const generateForm = byId<HTMLFormElement>('generate-form');
const generateName = byId<HTMLInputElement>('generate-name');
const generateType = byId<HTMLSelectElement>('generate-type');
const generatePassphrase = byId<HTMLInputElement>('generate-passphrase');
const generatePassphraseConfirm = byId<HTMLInputElement>('generate-passphrase-confirm');
const generateError = byId('generate-error');
const generateSubmit = byId<HTMLButtonElement>('generate-submit');
const generateCancel = byId<HTMLButtonElement>('generate-cancel');

const importToggle = byId<HTMLButtonElement>('import-toggle');
const importPanel = byId<HTMLElement>('import-panel');
const importForm = byId<HTMLFormElement>('import-form');
const importFile = byId<HTMLInputElement>('import-file');
const importKeyText = byId<HTMLTextAreaElement>('import-key-text');
const importName = byId<HTMLInputElement>('import-name');
const importError = byId('import-error');
const importSubmit = byId<HTMLButtonElement>('import-submit');
const importCancel = byId<HTMLButtonElement>('import-cancel');

function setAddKeyPanel(panel: 'generate' | 'import' | null): void {
  const generateOpen = panel === 'generate';
  const importOpen = panel === 'import';
  generatePanel.hidden = !generateOpen;
  importPanel.hidden = !importOpen;
  generateToggle.setAttribute('aria-expanded', String(generateOpen));
  importToggle.setAttribute('aria-expanded', String(importOpen));
}

const renameDialog = byId<HTMLDialogElement>('rename-dialog');
const renameForm = byId<HTMLFormElement>('rename-form');
const renameName = byId<HTMLInputElement>('rename-name');
const renameError = byId('rename-error');
const renameCancel = byId<HTMLButtonElement>('rename-cancel');
const renameSubmit = byId<HTMLButtonElement>('rename-submit');

const deleteDialog = byId<HTMLDialogElement>('delete-dialog');
const deleteForm = byId<HTMLFormElement>('delete-form');
const deleteKeyName = byId('delete-key-name');
const deleteError = byId('delete-error');
const deleteCancel = byId<HTMLButtonElement>('delete-cancel');
const deleteSubmit = byId<HTMLButtonElement>('delete-submit');

const copyPrivateDialog = byId<HTMLDialogElement>('copy-private-dialog');
const copyPrivateForm = byId<HTMLFormElement>('copy-private-form');
const copyPrivateKeyName = byId('copy-private-key-name');
const copyPrivateProtection = byId('copy-private-protection');
const copyPrivateMaster = byId<HTMLInputElement>('copy-private-master');
const copyPrivateKeyPasswordField = byId('copy-private-key-password-field');
const copyPrivateKeyPassword = byId<HTMLInputElement>('copy-private-key-password');
const copyPrivateVerifyError = byId('copy-private-verify-error');
const copyPrivateCancel = byId<HTMLButtonElement>('copy-private-cancel');
const copyPrivateVerifySubmit = byId<HTMLButtonElement>('copy-private-verify-submit');
const copyPrivateReady = byId('copy-private-ready');
const copyPrivateReadyText = byId('copy-private-ready-text');
const copyPrivateCopyError = byId('copy-private-copy-error');
const copyPrivateReadyCancel = byId<HTMLButtonElement>('copy-private-ready-cancel');
const copyPrivateCopySubmit = byId<HTMLButtonElement>('copy-private-copy-submit');

let currentState: UiState | null = null;
let lastScreen: UiState['vault']['status'] | null = null;
let refreshing = false;
let refreshQueued = false;
let renameKeyId: string | null = null;
let deleteKeyId: string | null = null;
let copyPrivateKeyId: string | null = null;
let copyPrivateKeyLabel = '';
let copyPrivateExportToken: string | null = null;
let copyPrivateRequestSeq = 0;

type MasterPasswordScreen = 'none' | 'locked';
type LockedView = 'unlock' | 'change';

let lockedView: LockedView = 'unlock';
let keepassAvailable = false;
let keepassHelperId: string | null = null;
let lastKeepassHelperId: string | null | undefined = undefined;
let keepassProbeSeq = 0;
let fillGeneration = 0;
let fillController: AbortController | null = null;
let fillStage: 'helper' | null = null;
let fillScreen: MasterPasswordScreen | null = null;

function announce(text: string): void {
  liveStatus.textContent = text;
}

function setFormError(element: HTMLElement, message: string | null, input?: HTMLElement): void {
  if (message) {
    element.textContent = message;
    element.hidden = false;
    if (input) input.setAttribute('aria-invalid', 'true');
  } else {
    element.textContent = '';
    element.hidden = true;
    if (input) input.removeAttribute('aria-invalid');
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error && error.message ? error.message : 'Something went wrong. Try again.';
}

async function withButton<T>(button: HTMLButtonElement, busyLabel: string, task: () => Promise<T>): Promise<T | null> {
  const original = Array.from(button.childNodes);
  button.disabled = true;
  button.replaceChildren(busyLabel);
  try {
    return await task();
  } finally {
    button.disabled = false;
    button.replaceChildren(...original);
  }
}

async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    announce(`${label} copied to the clipboard.`);
  } catch {
    announce(`Could not copy ${label.toLowerCase()}. Select the text and copy it manually.`);
  }
}

function formatTime(timestamp: number): string {
  try {
    return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch {
    return 'earlier';
  }
}

function formatTimeWithSeconds(timestamp: number): string {
  try {
    return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return 'later';
  }
}

function formatGrantRemaining(expiresAt: number, now = Date.now()): string {
  const remaining = expiresAt - now;
  if (remaining <= 0) return 'expired';
  if (remaining < 60_000) return 'in less than a minute';
  const minutes = Math.ceil(remaining / 60_000);
  if (minutes < 60) return `in ${minutes} min`;
  const hours = Math.floor(minutes / 60);
  const remainder = minutes % 60;
  return remainder === 0 ? `in ${hours} hr` : `in ${hours} hr ${remainder} min`;
}

function masterFillError(screen: MasterPasswordScreen): HTMLElement {
  return screen === 'none' ? createKeepassError : unlockKeepassError;
}

function showMasterFillError(screen: MasterPasswordScreen, message: string): void {
  const element = masterFillError(screen);
  element.textContent = message;
  element.hidden = false;
}

function clearMasterFillErrors(): void {
  for (const element of [createKeepassError, unlockKeepassError]) {
    element.textContent = '';
    element.hidden = true;
  }
}

function updateKeepassUi(): void {
  const screen = currentState?.vault.status ?? null;
  const unlockView = screen === 'locked' && lockedView === 'unlock';
  const canOffer = keepassAvailable && (screen === 'none' || unlockView);
  createKeepassRead.hidden = !(canOffer && screen === 'none');
  unlockKeepassRead.hidden = !(canOffer && unlockView);
  const busy = fillStage !== null;
  for (const button of [createKeepassRead, unlockKeepassRead]) {
    button.disabled = busy;
    const available = !button.hidden;
    button.setAttribute('aria-busy', String(busy && available));
    button.title = busy && available ? 'Waiting for KeePassHelper… (K)' : 'Fill from KeePassHelper (K)';
    button.setAttribute('aria-label', button.title);
  }
}

function cancelMasterFill(): void {
  if (fillStage === null && !fillController) return;
  fillGeneration++;
  fillController?.abort();
  fillController = null;
  fillStage = null;
  fillScreen = null;
  updateKeepassUi();
}

function clearChangePasswordError(): void {
  setFormError(changePasswordError, null);
  for (const input of [changePasswordCurrent, changePasswordNew, changePasswordConfirm]) {
    input.removeAttribute('aria-invalid');
  }
}

function hideUnlockSuccess(): void {
  unlockSuccess.textContent = '';
  unlockSuccess.hidden = true;
}

function setLockedView(view: LockedView): void {
  lockedView = view;
  const changing = view === 'change';
  lockedUnlockView.hidden = changing;
  lockedChangeView.hidden = !changing;
  screenLocked.setAttribute('aria-labelledby', changing ? 'change-password-heading' : 'unlock-heading');
  if (changing) {
    cancelMasterFill();
  } else {
    changePasswordForm.reset();
  }
  clearChangePasswordError();
  updateKeepassUi();
}

function openChangePasswordView(): void {
  hideUnlockSuccess();
  setFormError(unlockError, null, unlockPassword);
  changePasswordForm.reset();
  setLockedView('change');
  changePasswordCurrent.focus();
}

function closeChangePasswordView(): void {
  setLockedView('unlock');
  unlockPassword.focus();
}

async function probeKeepass(): Promise<void> {
  const extensionId = keepassHelperId;
  const sequence = ++keepassProbeSeq;
  if (!extensionId) {
    keepassAvailable = false;
    updateKeepassUi();
    return;
  }
  const available = await isKeePassHelperAvailable({ extensionId });
  if (sequence !== keepassProbeSeq) return;
  keepassAvailable = available;
  updateKeepassUi();
}

async function runMasterPasswordFill(screen: MasterPasswordScreen): Promise<void> {
  if (currentState?.vault.status !== screen || fillStage) return;

  const extensionId = keepassHelperId;
  if (!extensionId) return;
  const generation = ++fillGeneration;
  const controller = new AbortController();
  fillController = controller;
  fillScreen = screen;
  setFormError(masterFillError(screen), null);

  try {
    fillStage = 'helper';
    updateKeepassUi();
    const instruction = screen === 'none'
      ? 'Search for the entry that stores your Libre SSH Agent master password and press Password. This only fills the vault creation fields; it does not create the vault.'
      : 'Search for the entry that stores your Libre SSH Agent master password and press Password. This only fills the unlock field; it does not unlock the vault.';
    const result = await requestKeePassPassword({
      extensionId,
      automationKey: buildKeepassAutomationKey('master'),
      instruction,
      signal: controller.signal,
    });
    if (generation !== fillGeneration) return;
    if (currentState?.vault.status !== screen) return;

    switch (result.status) {
      case 'password': {
        if (screen === 'none') {
          createPassword.value = result.password;
          createConfirm.value = result.password;
          createConfirm.removeAttribute('aria-invalid');
          setFormError(createError, null, createPassword);
          createSubmit.focus();
          announce('Master password filled into both fields from KeePassHelper. Review it, then choose Create vault.');
        } else {
          unlockPassword.value = result.password;
          setFormError(unlockError, null, unlockPassword);
          unlockSubmit.focus();
          announce('Master password filled from KeePassHelper. Review it, then choose Unlock vault.');
        }
        setFormError(masterFillError(screen), null);
        break;
      }
      case 'cancelled':
        announce('KeePassHelper request cancelled.');
        break;
      case 'no-password':
        showMasterFillError(screen, 'KeePassHelper did not return a password. Select an entry and press Password, not Username.');
        break;
      case 'unavailable':
        keepassAvailable = false;
        showMasterFillError(screen, 'KeePassHelper is not available. Make sure it is installed and enabled.');
        break;
      case 'aborted':
        return;
    }
  } catch (error) {
    if (generation === fillGeneration) showMasterFillError(screen, errorMessage(error));
  } finally {
    if (generation === fillGeneration) {
      fillController = null;
      fillStage = null;
      fillScreen = null;
      updateKeepassUi();
    }
  }
}

async function refresh(): Promise<void> {
  if (refreshing) {
    refreshQueued = true;
    return;
  }
  refreshing = true;
  try {
    const state = await rpc<UiState>({ type: 'ui:get-state' });
    currentState = state;
    render(state);
  } catch (error) {
    vaultErrorBanner.textContent = errorMessage(error);
    vaultErrorBanner.hidden = false;
  } finally {
    refreshing = false;
    if (refreshQueued) {
      refreshQueued = false;
      void refresh();
    }
  }
}

function render(state: UiState): void {
  const { vault, agent, keys, decryptedKeys } = state;
  // A side panel can stay open across an extension reload. Fall back to empty
  // values if an older worker response omits newer fields.
  const nextKeepassId = typeof state.keepassHelper?.effectiveId === 'string' && state.keepassHelper.effectiveId
    ? state.keepassHelper.effectiveId
    : null;
  if (nextKeepassId !== lastKeepassHelperId) {
    lastKeepassHelperId = nextKeepassId;
    keepassHelperId = nextKeepassId;
    cancelMasterFill();
    keepassAvailable = false;
    updateKeepassUi();
    void probeKeepass();
  }
  const screen = vault.status;
  if (unlockMode) {
    if (screen !== 'locked') {
      window.close();
      return;
    }
    unlockRequestNotice.hidden = false;
    unlockLede.textContent = 'The vault is locked. Unlock it once to continue the waiting request.';
  }
  document.body.dataset.screen = screen;
  screenNone.hidden = screen !== 'none';
  screenLocked.hidden = screen !== 'locked';
  screenUnlocked.hidden = screen !== 'unlocked';
  lockButton.hidden = screen !== 'unlocked';

  headerStatus.textContent = unlockMode
    ? 'Unlock required'
    : screen === 'unlocked'
      ? 'Vault unlocked'
      : screen === 'locked'
        ? 'Vault locked'
        : 'No vault yet';

  if (vault.error) {
    vaultErrorBanner.textContent = vault.error;
    vaultErrorBanner.hidden = false;
  } else {
    vaultErrorBanner.hidden = true;
    vaultErrorBanner.textContent = '';
  }

  if (screen !== lastScreen) {
    const previous = lastScreen;
    lastScreen = screen;
    cancelMasterFill();
    clearMasterFillErrors();
    if (screen === 'locked') {
      setLockedView('unlock');
      hideUnlockSuccess();
      unlockPassword.value = '';
      setFormError(unlockError, null, unlockPassword);
      unlockPassword.focus();
    } else {
      if (lockedView !== 'unlock') setLockedView('unlock');
      hideUnlockSuccess();
      if (screen === 'none' && previous === null) {
        createPassword.focus();
      } else if (screen === 'unlocked') {
        agentToggle.focus();
      }
    }
  }

  const autoLockEnabled = state.autoLockEnabled === true;
  if (screen === 'unlocked') {
    renderAgent(agent);
    renderDecryptedKeys(decryptedKeys);
    renderKeys(keys);
    const minutes = Math.max(1, Math.round(vault.autoLockMs / 60_000));
    autoLockNote.textContent = autoLockEnabled
      ? `Vault auto-locks after ${minutes} minutes without signing activity. Keys stay in worker memory only while unlocked.`
      : 'Vault stays unlocked until you click Lock or close Chrome. Keys stay in worker memory only while unlocked.';
  } else {
    autoLockNote.textContent = autoLockEnabled
      ? 'Vault auto-locks after 15 minutes without signing activity.'
      : 'Vault stays unlocked until you click Lock or close Chrome.';
  }
  if (copyPrivateKeyId) {
    const stillAvailable = screen === 'unlocked' && keys.some((key) => key.id === copyPrivateKeyId);
    if (!stillAvailable && copyPrivateDialog.open) copyPrivateDialog.close();
  }
  updateKeepassUi();
}

function identityAgentConfig(socketPath: string): string {
  return `Host github.com\n  IdentityAgent ${socketPath}\n  IdentitiesOnly no\n  IdentityFile none\n`;
}

function renderAgent(agent: AgentStatus): void {
  agentBadge.className = 'badge';
  if (agent.status === 'online' && agent.ready) {
    agentBadge.textContent = 'Online';
    agentBadge.classList.add('badge-online');
    agentSummary.textContent = 'The native agent is running inside native-client and accepting SSH connections.';
    agentOnline.hidden = false;
    agentOffline.hidden = true;
    agentSocketPath.textContent = agent.socketPath || '';
    copyEnvButton.disabled = !agent.envCommand;
    identityAgentSnippet.textContent = agent.socketPath ? identityAgentConfig(agent.socketPath) : '';
    copyIdentityAgentButton.disabled = !agent.socketPath;
  } else if (agent.status === 'connecting') {
    agentBadge.textContent = 'Connecting';
    agentSummary.textContent = 'Starting the native agent through native-client…';
    agentOnline.hidden = true;
    agentOffline.hidden = true;
  } else {
    const isError = agent.status === 'error';
    agentBadge.textContent = isError ? 'Needs attention' : 'Offline';
    agentBadge.classList.add(isError ? 'badge-error' : 'badge-offline');
    agentSummary.textContent = 'The agent is not available, so SSH clients cannot list or use keys.';
    agentOnline.hidden = true;
    agentOffline.hidden = false;
    agentError.textContent = agent.error || (
      agent.status === 'offline'
        ? 'The native host is offline. It reconnects automatically when Chrome starts the extension worker.'
        : 'The native agent reported an error.'
    );
  }
}

function decryptedKeyMetaText(key: DecryptedKeyInfo, now = Date.now()): string {
  const decrypted = `decrypted ${formatTime(key.decryptedAt)} · signatures still confirmed unless this connection or a destination selection allows it`;
  return key.expiresAt == null
    ? `${decrypted} · until you lock or restart`
    : `${decrypted} · expires ${formatGrantRemaining(key.expiresAt, now)}`;
}

function renderDecryptedKeys(keys: DecryptedKeyInfo[]): void {
  grantsCard.hidden = keys.length === 0;
  grantsList.replaceChildren();
  for (const entry of keys) {
    const item = document.createElement('li');
    const key = document.createElement('span');
    key.className = 'grant-app';
    key.textContent = entry.keyName;
    const meta = document.createElement('span');
    meta.className = 'grant-meta';
    if (entry.expiresAt == null) {
      meta.textContent = decryptedKeyMetaText(entry);
    } else {
      meta.dataset.expiresAt = String(entry.expiresAt);
      meta.title = `Expires at ${formatTimeWithSeconds(entry.expiresAt)}`;
      meta.textContent = decryptedKeyMetaText(entry);
    }
    item.append(key, meta);
    grantsList.append(item);
  }
}

function updateDecryptionExpiries(): void {
  let refreshNeeded = false;
  for (const meta of Array.from(grantsList.querySelectorAll<HTMLElement>('[data-expires-at]'))) {
    const expiresAt = Number(meta.dataset.expiresAt);
    if (!Number.isFinite(expiresAt)) continue;
    const entry = currentState?.decryptedKeys.find((item) => item.expiresAt === expiresAt);
    if (!entry) continue;
    meta.textContent = decryptedKeyMetaText(entry);
    if (Date.now() >= expiresAt && meta.dataset.expired !== 'true') {
      meta.dataset.expired = 'true';
      refreshNeeded = true;
    }
  }
  // The worker removes expired decrypted keys through timers, but refresh as a
  // fallback if a broadcast was missed while the panel was open.
  if (refreshNeeded) void refresh();
}

setInterval(updateDecryptionExpiries, 15_000);

function makeButton(label: string, ariaLabel: string, className: string, onClick: () => void, accessKey: string): HTMLButtonElement {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = `btn btn-small ${className}`.trim();
  setAccessKeyLabel(button, label, accessKey);
  button.setAttribute('aria-label', ariaLabel);
  button.addEventListener('click', onClick);
  return button;
}

function renderKeys(keys: PublicKeyInfo[]): void {
  keyCount.textContent = `${keys.length} key${keys.length === 1 ? '' : 's'}`;
  keysEmpty.hidden = keys.length > 0;
  keysList.replaceChildren();

  for (const key of keys) {
    const item = document.createElement('li');
    item.className = 'key-card';

    const head = document.createElement('div');
    head.className = 'key-head';
    const name = document.createElement('span');
    name.className = 'key-name';
    name.textContent = key.name;
    name.title = key.name;
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = key.algorithm === 'ssh-ed25519'
      ? 'Ed25519'
      : key.algorithm === 'ecdsa-sha2-nistp384'
        ? 'ECDSA P-384'
        : `RSA ${key.rsaBits || ''}`.trim();
    const badges = document.createElement('span');
    badges.className = 'key-badges';
    badges.append(badge);
    if (key.passphraseProtected) {
      const protection = document.createElement('span');
      protection.className = 'badge';
      protection.textContent = 'Password';
      badges.append(protection);
    }
    head.append(name, badges);

    const fingerprint = document.createElement('code');
    fingerprint.className = 'key-fingerprint';
    fingerprint.textContent = key.fingerprint;
    fingerprint.title = key.fingerprint;

    const copyLabel = `Click to copy public key for ${key.name}. Shift+click to copy private key.`;
    const copyButton = makeButton(
      'Copy key',
      `Copy public key for ${key.name} (Shift+click to copy private key)`,
      '',
      () => {},
      'p',
    );
    copyButton.title = copyLabel;
    copyButton.addEventListener('click', (event) => {
      if (event.shiftKey) openCopyPrivateDialog(key);
      else void copyText(key.publicKeyLine, `Public key for ${key.name}`);
    });

    const actions = document.createElement('div');
    actions.className = 'key-actions';
    actions.append(
      copyButton,
      makeButton('Rename', `Rename ${key.name}`, '', () => openRenameDialog(key), 'n'),
      makeButton('Delete', `Delete ${key.name}`, 'btn-quiet danger-text', () => openDeleteDialog(key), 't'),
    );

    item.append(head, fingerprint, actions);
    keysList.append(item);
  }
}

function openRenameDialog(key: PublicKeyInfo): void {
  renameKeyId = key.id;
  renameName.value = key.name;
  setFormError(renameError, null, renameName);
  renameDialog.showModal();
}

function openDeleteDialog(key: PublicKeyInfo): void {
  deleteKeyId = key.id;
  deleteKeyName.textContent = key.name;
  setFormError(deleteError, null);
  deleteDialog.showModal();
}

function cancelPendingPrivateKeyExport(): void {
  const token = copyPrivateExportToken;
  copyPrivateExportToken = null;
  if (token) void rpc<null>({ type: 'key:cancel-export', token }).catch(() => {});
}

function resetCopyPrivateDialog(): void {
  copyPrivateRequestSeq++;
  cancelPendingPrivateKeyExport();
  copyPrivateKeyId = null;
  copyPrivateKeyLabel = '';
  copyPrivateForm.reset();
  copyPrivateMaster.value = '';
  copyPrivateKeyPassword.value = '';
  copyPrivateKeyPasswordField.hidden = true;
  copyPrivateForm.hidden = false;
  copyPrivateReady.hidden = true;
  copyPrivateMaster.removeAttribute('aria-invalid');
  copyPrivateKeyPassword.removeAttribute('aria-invalid');
  setFormError(copyPrivateVerifyError, null);
  setFormError(copyPrivateCopyError, null);
  copyPrivateVerifySubmit.disabled = false;
  copyPrivateVerifySubmit.textContent = 'Continue';
  copyPrivateCopySubmit.disabled = false;
  copyPrivateCopySubmit.textContent = 'Copy private key';
}

function openCopyPrivateDialog(key: PublicKeyInfo): void {
  copyPrivateKeyId = key.id;
  copyPrivateKeyLabel = key.name;
  copyPrivateKeyName.textContent = key.name;
  copyPrivateProtection.textContent = key.passphraseProtected
    ? 'This key is password-protected. The copy will be an encrypted OpenSSH private key and still requires that key password.'
    : 'This key has no separate key password. The copy will be an unencrypted OpenSSH private key.';
  copyPrivateForm.hidden = false;
  copyPrivateReady.hidden = true;
  setFormError(copyPrivateVerifyError, null);
  setFormError(copyPrivateCopyError, null);
  copyPrivateDialog.showModal();
  copyPrivateMaster.focus();
}

function showCopyPrivateReady(encrypted: boolean): void {
  copyPrivateReadyText.textContent = encrypted
    ? 'The copy is an encrypted OpenSSH private key and still requires its key password.'
    : 'The copy is an unencrypted OpenSSH private key. Anyone who obtains it can use it without a key password.';
  setFormError(copyPrivateVerifyError, null);
  setFormError(copyPrivateCopyError, null);
  copyPrivateForm.hidden = true;
  copyPrivateReady.hidden = false;
  copyPrivateCopySubmit.focus();
}

function showCopyPrivateVerifyAgain(message: string, input: HTMLElement): void {
  copyPrivateReady.hidden = true;
  copyPrivateForm.hidden = false;
  setFormError(copyPrivateCopyError, null);
  setFormError(copyPrivateVerifyError, message, input);
  input.focus();
}

// --- event wiring ----------------------------------------------------------

createForm.addEventListener('submit', (event) => {
  event.preventDefault();
  cancelMasterFill();
  setFormError(createKeepassError, null);
  const password = createPassword.value;
  if (password.length < MIN_MASTER_PASSWORD_LENGTH) {
    setFormError(
      createError,
      `Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`,
      createPassword,
    );
    createPassword.focus();
    return;
  }
  if (password !== createConfirm.value) {
    setFormError(createError, 'The two passwords do not match.', createConfirm);
    createConfirm.focus();
    return;
  }
  setFormError(createError, null, createPassword);
  createConfirm.removeAttribute('aria-invalid');
  void withButton(createSubmit, 'Creating vault…', async () => {
    try {
      await rpc<null>({ type: 'vault:create', password });
      createForm.reset();
      clearMasterFillErrors();
      announce('Vault created and unlocked.');
      await refresh();
    } catch (error) {
      setFormError(createError, errorMessage(error), createPassword);
    }
  });
});

unlockForm.addEventListener('submit', (event) => {
  event.preventDefault();
  cancelMasterFill();
  hideUnlockSuccess();
  setFormError(unlockKeepassError, null);
  const password = unlockPassword.value;
  if (!password) {
    setFormError(unlockError, 'Enter your master password.', unlockPassword);
    unlockPassword.focus();
    return;
  }
  setFormError(unlockError, null, unlockPassword);
  void withButton(unlockSubmit, 'Unlocking…', async () => {
    try {
      await rpc<null>({ type: 'vault:unlock', password });
      unlockForm.reset();
      clearMasterFillErrors();
      announce('Vault unlocked.');
      await refresh();
    } catch (error) {
      setFormError(unlockError, errorMessage(error), unlockPassword);
      unlockPassword.select();
    }
  });
});

changePasswordOpen.addEventListener('click', openChangePasswordView);
changePasswordCancel.addEventListener('click', closeChangePasswordView);

changePasswordForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const currentPassword = changePasswordCurrent.value;
  const newPassword = changePasswordNew.value;
  clearChangePasswordError();
  if (!currentPassword) {
    setFormError(changePasswordError, 'Enter your current master password.', changePasswordCurrent);
    changePasswordCurrent.focus();
    return;
  }
  if (newPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
    setFormError(
      changePasswordError,
      `New master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`,
      changePasswordNew,
    );
    changePasswordNew.focus();
    return;
  }
  if (newPassword !== changePasswordConfirm.value) {
    setFormError(changePasswordError, 'The two new passwords do not match.', changePasswordConfirm);
    changePasswordConfirm.focus();
    return;
  }
  changePasswordCancel.disabled = true;
  void withButton(changePasswordSubmit, 'Changing master password…', async () => {
    try {
      await rpc<null>({
        type: 'vault:change-password',
        currentPassword,
        newPassword,
      });
      changePasswordForm.reset();
      setLockedView('unlock');
      unlockPassword.value = '';
      setFormError(unlockError, null, unlockPassword);
      unlockSuccess.textContent = 'Master password changed. Unlock with your new password.';
      unlockSuccess.hidden = false;
      unlockPassword.focus();
      await refresh();
    } catch (error) {
      clearChangePasswordError();
      const code = (error as Error & { code?: string }).code;
      if (code === 'invalid-password') {
        setFormError(changePasswordError, errorMessage(error), changePasswordCurrent);
        changePasswordCurrent.focus();
        changePasswordCurrent.select();
      } else if (code === 'weak-password') {
        setFormError(changePasswordError, errorMessage(error), changePasswordNew);
        changePasswordNew.focus();
      } else {
        setFormError(changePasswordError, errorMessage(error));
      }
    }
  }).finally(() => {
    changePasswordCancel.disabled = false;
  });
});

settingsButton.addEventListener('click', () => {
  void chrome.runtime.openOptionsPage().catch(() => {
    vaultErrorBanner.textContent = 'The settings page could not be opened.';
    vaultErrorBanner.hidden = false;
  });
});

lockButton.addEventListener('click', () => {
  void withButton(lockButton, 'Locking…', async () => {
    try {
      await rpc<null>({ type: 'vault:lock' });
      announce('Vault locked. SSH keys are unavailable until you unlock again.');
      await refresh();
    } catch (error) {
      vaultErrorBanner.textContent = errorMessage(error);
      vaultErrorBanner.hidden = false;
    }
  });
});

copyEnvButton.addEventListener('click', () => {
  const command = currentState?.agent.envCommand;
  if (command) void copyText(command, 'SSH_AUTH_SOCK export command');
});

copyIdentityAgentButton.addEventListener('click', () => {
  const socketPath = currentState?.agent.socketPath;
  if (socketPath) void copyText(identityAgentConfig(socketPath), '~/.ssh/config snippet');
});

reconnectButton.addEventListener('click', () => {
  void withButton(reconnectButton, 'Reconnecting…', async () => {
    try {
      await rpc<null>({ type: 'ui:reconnect' });
      await refresh();
    } catch (error) {
      agentError.textContent = errorMessage(error);
    }
  });
});

revokeGrantsButton.addEventListener('click', () => {
  void withButton(revokeGrantsButton, 'Forgetting…', async () => {
    try {
      await rpc<null>({ type: 'ui:revoke-decrypted-keys' });
      announce('All decrypted keys forgotten.');
      await refresh();
    } catch (error) {
      announce(errorMessage(error));
    }
  });
});

generateToggle.addEventListener('click', () => {
  setAddKeyPanel(generatePanel.hidden ? 'generate' : null);
});

importToggle.addEventListener('click', () => {
  setAddKeyPanel(importPanel.hidden ? 'import' : null);
});

generateCancel.addEventListener('click', () => {
  setAddKeyPanel(null);
  generateToggle.focus();
});

importCancel.addEventListener('click', () => {
  setAddKeyPanel(null);
  importToggle.focus();
});

generateForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const name = generateName.value.trim();
  if (!name) {
    setFormError(generateError, 'Enter a name for the key.', generateName);
    generateName.focus();
    return;
  }
  const passphrase = generatePassphrase.value;
  if (passphrase !== generatePassphraseConfirm.value) {
    setFormError(generateError, 'The key passphrases do not match.', generatePassphraseConfirm);
    generatePassphraseConfirm.focus();
    return;
  }
  if (passphrase.length > 1024) {
    setFormError(generateError, 'Key passphrase is too long.', generatePassphrase);
    generatePassphrase.focus();
    return;
  }
  setFormError(generateError, null, generateName);
  generatePassphrase.removeAttribute('aria-invalid');
  generatePassphraseConfirm.removeAttribute('aria-invalid');
  const keyType = generateType.value as 'ed25519' | 'ecdsa-p384' | 'rsa-3072' | 'rsa-4096';
  const generatingLabel = keyType === 'rsa-3072' || keyType === 'rsa-4096'
    ? 'Generating RSA key…'
    : keyType === 'ecdsa-p384'
      ? 'Generating ECDSA key…'
      : 'Generating…';
  void withButton(generateSubmit, generatingLabel, async () => {
    try {
      await rpc<null>({ type: 'key:generate', name, keyType, passphrase });
      generatePassphrase.value = '';
      generatePassphraseConfirm.value = '';
      generateForm.reset();
      setAddKeyPanel(null);
      generateToggle.focus();
      announce(
        passphrase.length > 0
          ? `Key "${name}" generated with a key password. Enter it when signing.`
          : `Key "${name}" generated. Copy its public key and add it to the remote service.`,
      );
      await refresh();
    } catch (error) {
      setFormError(generateError, errorMessage(error), generateName);
    }
  });
});

function clearImportSecrets(): void {
  importKeyText.value = '';
  importFile.value = '';
}

async function completeImport(): Promise<void> {
  clearImportSecrets();
  setFormError(importError, null, importKeyText);
  importForm.reset();
  importFile.value = '';
  setAddKeyPanel(null);
  importToggle.focus();
  announce('Key imported and encrypted in the vault.');
  await refresh();
}

importFile.addEventListener('change', () => {
  const file = importFile.files?.[0];
  if (!file) return;
  if (file.size > 512 * 1024) {
    setFormError(importError, 'Key file is too large. OpenSSH private keys are normally a few kilobytes.', importFile);
    importFile.value = '';
    importFile.focus();
    return;
  }
  void file.text().then((text) => {
    importKeyText.value = text;
    importFile.removeAttribute('aria-invalid');
    setFormError(importError, null, importKeyText);
  }, () => {
    setFormError(importError, 'The selected file could not be read.', importFile);
  });
});

importForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const keyText = importKeyText.value.trim();
  if (!keyText) {
    setFormError(importError, 'Paste an OpenSSH private key or choose a file to import.', importKeyText);
    importKeyText.focus();
    return;
  }
  if (keyText.length > 1024 * 1024) {
    setFormError(importError, 'Key file is too large. OpenSSH private keys are normally a few kilobytes.', importKeyText);
    importKeyText.focus();
    return;
  }
  const name = importName.value.trim();
  setFormError(importError, null, importKeyText);
  void withButton(importSubmit, 'Importing…', async () => {
    try {
      await rpc<null>({ type: 'key:import', name, fileText: keyText });
      await completeImport();
    } catch (error) {
      setFormError(importError, errorMessage(error), importKeyText);
    }
  });
});

renameCancel.addEventListener('click', () => renameDialog.close());
deleteCancel.addEventListener('click', () => deleteDialog.close());
copyPrivateCancel.addEventListener('click', () => copyPrivateDialog.close());
copyPrivateReadyCancel.addEventListener('click', () => copyPrivateDialog.close());
renameDialog.addEventListener('close', () => {
  renameKeyId = null;
  setFormError(renameError, null, renameName);
});
deleteDialog.addEventListener('close', () => {
  deleteKeyId = null;
  setFormError(deleteError, null);
});
copyPrivateDialog.addEventListener('close', () => resetCopyPrivateDialog());

copyPrivateForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (!copyPrivateKeyId) return;
  const id = copyPrivateKeyId;
  const masterPassword = copyPrivateMaster.value;
  copyPrivateMaster.value = '';
  if (!masterPassword) {
    setFormError(copyPrivateVerifyError, 'Enter your master password.', copyPrivateMaster);
    copyPrivateMaster.focus();
    return;
  }
  let keyPassword: string | undefined;
  if (!copyPrivateKeyPasswordField.hidden) {
    keyPassword = copyPrivateKeyPassword.value;
    copyPrivateKeyPassword.value = '';
    if (!keyPassword) {
      setFormError(copyPrivateVerifyError, 'Enter the key password.', copyPrivateKeyPassword);
      copyPrivateKeyPassword.focus();
      return;
    }
  }
  setFormError(copyPrivateVerifyError, null, copyPrivateMaster);
  copyPrivateKeyPassword.removeAttribute('aria-invalid');
  const sequence = ++copyPrivateRequestSeq;
  void withButton(copyPrivateVerifySubmit, 'Verifying…', async () => {
    try {
      const authorization = await rpc<PrivateKeyExportAuthorization>({
        type: 'key:authorize-export',
        id,
        masterPassword,
        ...(keyPassword !== undefined ? { keyPassword } : {}),
      });
      if (sequence !== copyPrivateRequestSeq || !copyPrivateDialog.open) {
        void rpc<null>({ type: 'key:cancel-export', token: authorization.token }).catch(() => {});
        return;
      }
      copyPrivateExportToken = authorization.token;
      showCopyPrivateReady(authorization.encrypted);
    } catch (error) {
      if (sequence !== copyPrivateRequestSeq) return;
      const code = error instanceof Error ? (error as Error & { code?: string }).code : undefined;
      if (code === 'passphrase-required') {
        copyPrivateKeyPasswordField.hidden = false;
        setFormError(copyPrivateVerifyError, 'Enter the key password.', copyPrivateKeyPassword);
        copyPrivateKeyPassword.focus();
        return;
      }
      if (code === 'wrong-passphrase' && !copyPrivateKeyPasswordField.hidden) {
        setFormError(copyPrivateVerifyError, 'Wrong key password.', copyPrivateKeyPassword);
        copyPrivateKeyPassword.focus();
        return;
      }
      setFormError(copyPrivateVerifyError, errorMessage(error), copyPrivateMaster);
      copyPrivateMaster.focus();
    }
  });
});

copyPrivateCopySubmit.addEventListener('click', () => {
  if (!copyPrivateExportToken) return;
  const token = copyPrivateExportToken;
  copyPrivateExportToken = null;
  setFormError(copyPrivateCopyError, null);
  void withButton(copyPrivateCopySubmit, 'Copying…', async () => {
    try {
      const result = await rpc<PrivateKeyExportResult>({ type: 'key:confirm-export', token });
      const keyText = result.keyText;
      result.keyText = '';
      try {
        await navigator.clipboard.writeText(keyText);
      } catch {
        showCopyPrivateVerifyAgain(
          'Could not write the key to the clipboard. Verify your master password to try again.',
          copyPrivateMaster,
        );
        return;
      }
      const label = copyPrivateKeyLabel;
      copyPrivateDialog.close();
      announce(`Private key for ${label} copied to the clipboard.`);
    } catch (error) {
      const code = error instanceof Error ? (error as Error & { code?: string }).code : undefined;
      if (code === 'invalid-export-token' || code === 'vault-locked') {
        showCopyPrivateVerifyAgain(errorMessage(error), copyPrivateMaster);
        return;
      }
      setFormError(copyPrivateCopyError, errorMessage(error));
    }
  });
});

renameForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (!renameKeyId) return;
  const name = renameName.value.trim();
  if (!name) {
    setFormError(renameError, 'Enter a name for the key.', renameName);
    renameName.focus();
    return;
  }
  setFormError(renameError, null, renameName);
  const id = renameKeyId;
  void withButton(renameSubmit, 'Saving…', async () => {
    try {
      await rpc<null>({ type: 'key:rename', id, name });
      renameDialog.close();
      announce('Key renamed.');
      await refresh();
    } catch (error) {
      setFormError(renameError, errorMessage(error), renameName);
    }
  });
});

deleteForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (!deleteKeyId) return;
  const id = deleteKeyId;
  void withButton(deleteSubmit, 'Deleting…', async () => {
    try {
      await rpc<null>({ type: 'key:delete', id });
      deleteDialog.close();
      announce('Key deleted.');
      await refresh();
    } catch (error) {
      setFormError(deleteError, errorMessage(error));
    }
  });
});

createKeepassRead.addEventListener('click', () => void runMasterPasswordFill('none'));
unlockKeepassRead.addEventListener('click', () => void runMasterPasswordFill('locked'));
for (const input of [createPassword, createConfirm]) {
  input.addEventListener('input', () => {
    cancelMasterFill();
    setFormError(createKeepassError, null);
  });
}
unlockPassword.addEventListener('input', () => {
  cancelMasterFill();
  hideUnlockSuccess();
  setFormError(unlockKeepassError, null);
});
for (const input of [changePasswordCurrent, changePasswordNew, changePasswordConfirm]) {
  input.addEventListener('input', clearChangePasswordError);
}

chrome.runtime.onMessage.addListener((message: unknown) => {
  if (message && typeof message === 'object' && (message as { type?: string }).type === 'agent:state-changed') {
    void refresh();
  }
});

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') void refresh();
});

window.addEventListener('focus', () => {
  if (!keepassAvailable) void probeKeepass();
});

void refresh();
setInterval(() => {
  if (document.visibilityState === 'visible') void refresh();
}, 4000);
