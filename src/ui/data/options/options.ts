// Official extension options page. Agent/destination settings are plaintext
// local metadata, so they remain editable while private keys are locked.
// KeePassHelper preferences are stored locally for the same reason.

import {
  DEFAULT_TIMED_GRANT_MINUTES,
  isTimedGrantMinutes,
  MAX_BACKUP_FILE_BYTES,
  type AgentSettings,
  type BackupExportResult,
  type DestinationSelectionView,
  type RpcRequest,
  type RpcResponse,
  type UiState,
} from '../../../shared/protocol';
import {
  detectBrowserFamily,
  normalizeCustomKeepassHelperId,
  type KeepassBrowserFamily,
} from '../../../shared/keepass';
import { setAccessKeyLabel } from '../../access-key';

function byId<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing element #${id}`);
  return element as T;
}

async function rpc<T>(request: RpcRequest): Promise<T> {
  let response: RpcResponse<T> | undefined;
  try {
    response = (await chrome.runtime.sendMessage(request)) as RpcResponse<T> | undefined;
  } catch {
    throw new Error('The extension worker is not reachable. Try reloading this page.');
  }
  if (!response) throw new Error('The extension worker did not respond.');
  if (!response.ok) {
    const error = new Error(response.error.message);
    (error as Error & { code?: string }).code = response.error.code;
    throw error;
  }
  return response.data;
}

function errorMessage(error: unknown): string {
  return error instanceof Error && error.message ? error.message : 'Something went wrong. Try again.';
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

const liveStatus = byId('live-status');
const loadError = byId('load-error');
const optionsSubtitle = byId('options-subtitle');
const versionLine = byId('version-line');

const detectedBrowser = byId('detected-browser');
const defaultKeepassId = byId('default-keepass-id');
const effectiveKeepassId = byId('effective-keepass-id');
const keepassForm = byId<HTMLFormElement>('keepass-form');
const customKeepassInput = byId<HTMLInputElement>('custom-keepass-id');
const keepassError = byId('keepass-error');
const keepassSave = byId<HTMLButtonElement>('keepass-save');
const keepassReset = byId<HTMLButtonElement>('keepass-reset');

const autoLockForm = byId<HTMLFormElement>('auto-lock-form');
const settingAutoLock = byId<HTMLInputElement>('setting-auto-lock');
const autoLockError = byId('auto-lock-error');
const autoLockSave = byId<HTMLButtonElement>('auto-lock-save');

const sshAgentActivePath = byId('ssh-agent-active-path');
const sshAgentPathStatus = byId('ssh-agent-path-status');
const sshAgentPathForm = byId<HTMLFormElement>('ssh-agent-path-form');
const sshAgentPathInput = byId<HTMLInputElement>('ssh-agent-socket-path');
const sshAgentPathError = byId('ssh-agent-path-error');
const sshAgentPathSave = byId<HTMLButtonElement>('ssh-agent-path-save');
const sshAgentPathGenerate = byId<HTMLButtonElement>('ssh-agent-path-generate');

const agentLockedNotice = byId('agent-settings-locked');
const agentForm = byId<HTMLFormElement>('agent-settings-form');
const settingForwarding = byId<HTMLInputElement>('setting-forwarding');
const settingUnbound = byId<HTMLSelectElement>('setting-unbound');
const settingTimedSelection = byId<HTMLSelectElement>('setting-timed-selection');
const settingTimedDecryption = byId<HTMLSelectElement>('setting-timed-decryption');
const agentSettingsError = byId('agent-settings-error');
const agentSettingsSave = byId<HTMLButtonElement>('agent-settings-save');

const destinationCount = byId('destination-count');
const destinationsList = byId<HTMLUListElement>('destinations-list');
const destinationsEmpty = byId('destinations-empty');
const destinationsError = byId('destinations-error');

const backupUnavailable = byId('backup-unavailable');
const backupError = byId('backup-error');
const backupStatus = byId('backup-status');
const backupExportOpen = byId<HTMLButtonElement>('backup-export-open');
const backupImportOpen = byId<HTMLButtonElement>('backup-import-open');
const backupFile = byId<HTMLInputElement>('backup-file');

const exportDialog = byId<HTMLDialogElement>('export-dialog');
const exportForm = byId<HTMLFormElement>('export-form');
const exportPassword = byId<HTMLInputElement>('export-password');
const exportError = byId('export-error');
const exportCancel = byId<HTMLButtonElement>('export-cancel');
const exportSubmit = byId<HTMLButtonElement>('export-submit');

const importDialog = byId<HTMLDialogElement>('import-dialog');
const importForm = byId<HTMLFormElement>('import-form');
const importFileName = byId('import-file-name');
const importPassword = byId<HTMLInputElement>('import-password');
const importError = byId('import-error');
const importCancel = byId<HTMLButtonElement>('import-cancel');
const importSubmit = byId<HTMLButtonElement>('import-submit');

let keepassDirty = false;
let autoLockDirty = false;
let sshAgentPathDirty = false;
let agentDirty = false;
let legacyAlwaysConfirmSelection = true;
let exportBusy = false;
let importBusy = false;
let pendingImportText: string | null = null;

function announce(text: string): void {
  liveStatus.textContent = text;
}

function browserLabel(family: KeepassBrowserFamily): string {
  switch (family) {
    case 'edge':
      return 'Microsoft Edge';
    case 'firefox':
      return 'Mozilla Firefox';
    case 'opera':
      return 'Opera';
    default:
      return 'Chrome / Chromium';
  }
}

function normalizeUnboundPolicy(value: unknown): AgentSettings['unboundPolicy'] {
  if (value === 'none') return 'none';
  if (value === 'offer-all') return 'offer-all';
  return 'ask';
}

function normalizeTimed(value: unknown): AgentSettings['selectionTimedMinutes'] {
  const minutes = typeof value === 'string' ? Number(value) : value;
  return isTimedGrantMinutes(minutes) ? minutes : DEFAULT_TIMED_GRANT_MINUTES;
}

function applyAgentSettings(settings: Partial<AgentSettings> | null | undefined): void {
  const value = settings ?? {};
  legacyAlwaysConfirmSelection = typeof value.alwaysConfirmSelection === 'boolean'
    ? value.alwaysConfirmSelection
    : true;
  settingForwarding.checked = value.allowForwarding === true;
  settingUnbound.value = normalizeUnboundPolicy(value.unboundPolicy);
  settingTimedSelection.value = String(normalizeTimed(value.selectionTimedMinutes));
  settingTimedDecryption.value = String(normalizeTimed(value.decryptionTimedMinutes));
}

function makeButton(label: string, ariaLabel: string, className: string, onClick: () => void, accessKey: string): HTMLButtonElement {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = `btn btn-small ${className}`.trim();
  setAccessKeyLabel(button, label, accessKey);
  button.setAttribute('aria-label', ariaLabel);
  button.addEventListener('click', onClick);
  return button;
}

function selectionExpiryText(selection: DestinationSelectionView): string {
  if (selection.mode === 'session' || selection.expiresAt == null) return 'Until you lock the vault or restart Chrome';
  return `Until ${new Date(selection.expiresAt).toLocaleTimeString()}`;
}

function renderDestinations(selections: DestinationSelectionView[]): void {
  destinationCount.textContent = `${selections.length} active`;
  destinationsEmpty.hidden = selections.length > 0;
  destinationsList.replaceChildren();

  for (const selection of selections) {
    const item = document.createElement('li');
    item.className = 'destination-card';

    const head = document.createElement('div');
    head.className = 'destination-head';
    const name = document.createElement('span');
    name.className = 'destination-name';
    name.textContent = selection.label && selection.label.length > 0 ? selection.label : 'Verified destination';
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = selection.mode === 'session' ? 'Session' : 'Timed';
    head.append(name, badge);

    const fingerprint = document.createElement('code');
    fingerprint.className = 'destination-fingerprint';
    fingerprint.textContent = `${selection.keyType} · ${selection.fingerprint}`;

    const keys = document.createElement('p');
    keys.className = 'destination-keys';
    keys.textContent = selection.keyNames.length > 0
      ? `Keys: ${selection.keyNames.join(', ')}`
      : 'No keys available. The next connection offers nothing.';

    const expiry = document.createElement('p');
    expiry.className = 'destination-keys';
    expiry.textContent = selectionExpiryText(selection);

    const actions = document.createElement('div');
    actions.className = 'destination-actions';
    actions.append(
      makeButton('Remove', 'Remove destination selection', 'btn-quiet danger-text', () => {
        void removeSelection(selection);
      }, 'o'),
    );

    item.append(head, fingerprint, keys, expiry, actions);
    destinationsList.append(item);
  }
}

async function removeSelection(selection: DestinationSelectionView): Promise<void> {
  setFormError(destinationsError, null);
  try {
    await rpc<null>({ type: 'ui:remove-destination-selection', fingerprint: selection.fingerprint });
    announce('Destination selection removed. The next connection from it will ask again.');
    await refresh();
  } catch (error) {
    setFormError(destinationsError, errorMessage(error));
  }
}

function render(state: UiState): void {
  const tooOld = 'Fields are missing from the worker response. Reload the extension.';
  const helper = state.keepassHelper;
  if (!helper) {
    setFormError(loadError, tooOld);
    return;
  }

  optionsSubtitle.textContent = 'Settings are saved locally for this browser profile.';
  const hasVault = state.vault.status !== 'none';
  backupUnavailable.hidden = hasVault;
  backupExportOpen.disabled = !hasVault;
  backupImportOpen.disabled = false;
  detectedBrowser.textContent = browserLabel(detectBrowserFamily(navigator.userAgent));

  if (helper.defaultId) {
    defaultKeepassId.textContent = helper.defaultId;
  } else {
    defaultKeepassId.textContent = 'No built-in default for this browser';
  }
  if (helper.effectiveId) {
    effectiveKeepassId.textContent = helper.effectiveId;
    effectiveKeepassId.removeAttribute('aria-invalid');
  } else {
    effectiveKeepassId.textContent = 'None — enter a custom ID to enable KeePassHelper';
  }
  customKeepassInput.placeholder = helper.defaultId ?? 'Enter a custom extension ID';
  if (!keepassDirty) customKeepassInput.value = helper.customId ?? '';
  if (!autoLockDirty) settingAutoLock.checked = state.autoLockEnabled === true;

  const configuredPath = typeof state.sshAgentSocketPath === 'string' ? state.sshAgentSocketPath : '';
  if (!sshAgentPathDirty) sshAgentPathInput.value = configuredPath;
  sshAgentActivePath.textContent = state.agent?.socketPath || 'Not connected';
  if (state.agent?.ready) {
    sshAgentPathStatus.textContent = 'Online';
  } else if (state.agent?.status === 'error' && state.agent.error) {
    sshAgentPathStatus.textContent = state.agent.error;
  } else if (state.agent?.status === 'offline') {
    sshAgentPathStatus.textContent = 'Offline';
  } else {
    sshAgentPathStatus.textContent = 'Connecting…';
  }

  if (state.vault.status === 'none') {
    agentForm.hidden = true;
    agentLockedNotice.hidden = false;
    agentLockedNotice.textContent = 'Create a vault in the side panel to configure agent and destination settings.';
    agentDirty = false;
  } else {
    agentLockedNotice.hidden = true;
    agentForm.hidden = false;
    if (!agentDirty) applyAgentSettings(state.settings);
  }
  renderDestinations(Array.isArray(state.destinationSelections) ? state.destinationSelections : []);
}

async function refresh(): Promise<void> {
  try {
    const state = await rpc<UiState>({ type: 'ui:get-state' });
    loadError.hidden = true;
    loadError.textContent = '';
    render(state);
  } catch (error) {
    loadError.textContent = errorMessage(error);
    loadError.hidden = false;
  }
}

function clearBackupFeedback(): void {
  setFormError(backupError, null);
  backupStatus.hidden = true;
  backupStatus.textContent = '';
}

function showBackupSuccess(message: string): void {
  clearBackupFeedback();
  backupStatus.textContent = message;
  backupStatus.hidden = false;
  announce(message);
}

function downloadBackupFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function setExportBusy(busy: boolean): void {
  exportBusy = busy;
  exportSubmit.disabled = busy;
  exportCancel.disabled = busy;
  exportSubmit.textContent = busy ? 'Encrypting…' : 'Export backup';
  if (busy) exportDialog.setAttribute('aria-busy', 'true');
  else exportDialog.removeAttribute('aria-busy');
}

function resetExportDialog(): void {
  exportPassword.value = '';
  setFormError(exportError, null, exportPassword);
  setExportBusy(false);
}

function setImportBusy(busy: boolean): void {
  importBusy = busy;
  importSubmit.disabled = busy;
  importCancel.disabled = busy;
  if (busy) importSubmit.replaceChildren('Restoring…');
  else setAccessKeyLabel(importSubmit, 'Restore backup', 'r');
  if (busy) importDialog.setAttribute('aria-busy', 'true');
  else importDialog.removeAttribute('aria-busy');
}

function resetImportDialog(): void {
  importPassword.value = '';
  importFileName.textContent = '';
  setFormError(importError, null, importPassword);
  setImportBusy(false);
}

backupExportOpen.addEventListener('click', () => {
  if (backupExportOpen.disabled) return;
  clearBackupFeedback();
  resetExportDialog();
  exportDialog.showModal();
  exportPassword.focus();
});

backupImportOpen.addEventListener('click', () => {
  if (backupImportOpen.disabled) return;
  clearBackupFeedback();
  backupFile.value = '';
  backupFile.click();
});

backupFile.addEventListener('change', () => {
  const file = backupFile.files && backupFile.files[0];
  backupFile.value = '';
  if (!file) return;
  clearBackupFeedback();
  if (file.size > MAX_BACKUP_FILE_BYTES) {
    setFormError(backupError, 'The backup file is too large.');
    return;
  }
  void (async () => {
    let text: string;
    try {
      text = await file.text();
    } catch {
      setFormError(backupError, 'The backup file could not be read.');
      return;
    }
    if (text.length === 0) {
      setFormError(backupError, 'The backup file is empty.');
      return;
    }
    if (text.length > MAX_BACKUP_FILE_BYTES) {
      setFormError(backupError, 'The backup file is too large.');
      return;
    }
    resetImportDialog();
    pendingImportText = text;
    importFileName.textContent = file.name;
    importDialog.showModal();
    importCancel.focus();
  })();
});

exportForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (exportBusy) return;
  const password = exportPassword.value;
  if (!password) {
    setFormError(exportError, 'Enter your master password.', exportPassword);
    exportPassword.focus();
    return;
  }
  setFormError(exportError, null, exportPassword);
  setExportBusy(true);
  void (async () => {
    try {
      const result = await rpc<BackupExportResult>({
        type: 'backup:export',
        masterPassword: password,
      });
      downloadBackupFile(result.filename, result.content);
      exportDialog.close();
      showBackupSuccess(`Encrypted backup downloaded: ${result.filename}`);
    } catch (error) {
      setFormError(exportError, errorMessage(error), exportPassword);
      exportPassword.focus();
    } finally {
      setExportBusy(false);
    }
  })();
});

exportCancel.addEventListener('click', () => {
  if (!exportBusy) exportDialog.close();
});

exportDialog.addEventListener('cancel', (event) => {
  if (exportBusy) event.preventDefault();
});

exportDialog.addEventListener('close', () => {
  resetExportDialog();
});

importForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (importBusy) return;
  if (!pendingImportText) {
    setFormError(importError, 'Choose a backup file to restore.', importPassword);
    return;
  }
  const password = importPassword.value;
  if (!password) {
    setFormError(importError, 'Enter the backup password.', importPassword);
    importPassword.focus();
    return;
  }
  setFormError(importError, null, importPassword);
  const fileText = pendingImportText;
  setImportBusy(true);
  void (async () => {
    try {
      await rpc<null>({ type: 'backup:import', password, fileText });
      pendingImportText = null;
      importDialog.close();
      showBackupSuccess('Backup restored. Unlock the vault with its master password.');
      await refresh();
    } catch (error) {
      setFormError(importError, errorMessage(error), importPassword);
      importPassword.focus();
    } finally {
      setImportBusy(false);
    }
  })();
});

importCancel.addEventListener('click', () => {
  if (!importBusy) importDialog.close();
});

importDialog.addEventListener('cancel', (event) => {
  if (importBusy) event.preventDefault();
});

importDialog.addEventListener('close', () => {
  pendingImportText = null;
  resetImportDialog();
});

async function saveKeepassId(
  rawValue: string | null,
  sourceButton: HTMLButtonElement,
  busyLabel: string,
): Promise<void> {
  const normalized = normalizeCustomKeepassHelperId(rawValue);
  if (!normalized.ok) {
    setFormError(keepassError, normalized.message, customKeepassInput);
    customKeepassInput.focus();
    return;
  }
  setFormError(keepassError, null, customKeepassInput);
  keepassSave.disabled = true;
  keepassReset.disabled = true;
  const original = Array.from(sourceButton.childNodes);
  sourceButton.replaceChildren(busyLabel);
  try {
    await rpc<null>({ type: 'ui:update-keepass-settings', extensionId: normalized.value });
    keepassDirty = false;
    if (normalized.value === null) customKeepassInput.value = '';
    announce(normalized.value === null
      ? 'KeePassHelper is using the browser default ID.'
      : 'KeePassHelper extension ID saved.');
    await refresh();
  } catch (error) {
    setFormError(keepassError, errorMessage(error), customKeepassInput);
  } finally {
    sourceButton.replaceChildren(...original);
    keepassSave.disabled = false;
    keepassReset.disabled = false;
  }
}

keepassForm.addEventListener('submit', (event) => {
  event.preventDefault();
  void saveKeepassId(customKeepassInput.value, keepassSave, 'Saving…');
});

keepassReset.addEventListener('click', () => {
  void saveKeepassId(null, keepassReset, 'Resetting…');
});

customKeepassInput.addEventListener('input', () => {
  keepassDirty = true;
  setFormError(keepassError, null, customKeepassInput);
});

settingAutoLock.addEventListener('change', () => {
  autoLockDirty = true;
  setFormError(autoLockError, null);
});

autoLockForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const enabled = settingAutoLock.checked;
  setFormError(autoLockError, null);
  void withButton(autoLockSave, 'Saving…', async () => {
    try {
      await rpc<null>({ type: 'ui:update-auto-lock', enabled });
      autoLockDirty = false;
      announce(enabled
        ? 'Auto-lock enabled: the vault locks after 15 minutes without signing activity.'
        : 'Auto-lock disabled: the vault stays unlocked until you lock it or close Chrome.');
      await refresh();
    } catch (error) {
      setFormError(autoLockError, errorMessage(error));
    }
  });
});

sshAgentPathInput.addEventListener('input', () => {
  sshAgentPathDirty = true;
  setFormError(sshAgentPathError, null, sshAgentPathInput);
});

sshAgentPathForm.addEventListener('submit', (event) => {
  event.preventDefault();
  setFormError(sshAgentPathError, null, sshAgentPathInput);
  void withButton(sshAgentPathSave, 'Saving…', async () => {
    try {
      await rpc<null>({ type: 'ui:update-agent-socket-path', path: sshAgentPathInput.value });
      sshAgentPathDirty = false;
      announce('SSH agent socket path saved. The agent is restarting.');
      await refresh();
    } catch (error) {
      setFormError(sshAgentPathError, errorMessage(error), sshAgentPathInput);
    }
  });
});

sshAgentPathGenerate.addEventListener('click', () => {
  setFormError(sshAgentPathError, null, sshAgentPathInput);
  void withButton(sshAgentPathGenerate, 'Generating…', async () => {
    try {
      await rpc<null>({ type: 'ui:generate-agent-socket-path' });
      sshAgentPathDirty = false;
      announce('Generated a new unique SSH agent socket path. The agent is restarting.');
      await refresh();
    } catch (error) {
      setFormError(sshAgentPathError, errorMessage(error), sshAgentPathInput);
    }
  });
});

for (const control of [settingForwarding, settingUnbound, settingTimedSelection, settingTimedDecryption]) {
  control.addEventListener('change', () => {
    agentDirty = true;
    setFormError(agentSettingsError, null);
  });
}

agentForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const settings: AgentSettings = {
    alwaysConfirmSelection: legacyAlwaysConfirmSelection,
    allowForwarding: settingForwarding.checked,
    unboundPolicy: normalizeUnboundPolicy(settingUnbound.value),
    selectionTimedMinutes: normalizeTimed(settingTimedSelection.value),
    decryptionTimedMinutes: normalizeTimed(settingTimedDecryption.value),
  };
  setFormError(agentSettingsError, null);
  void withButton(agentSettingsSave, 'Saving…', async () => {
    try {
      await rpc<null>({ type: 'ui:update-settings', settings });
      agentDirty = false;
      announce('Agent and destination settings saved.');
      await refresh();
    } catch (error) {
      setFormError(agentSettingsError, errorMessage(error));
    }
  });
});

chrome.runtime.onMessage.addListener((message: unknown) => {
  if (message && typeof message === 'object' && (message as { type?: string }).type === 'agent:state-changed') {
    void refresh();
  }
});

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') void refresh();
});

try {
  versionLine.textContent = `Libre SSH Agent ${chrome.runtime.getManifest().version}`;
} catch {
  versionLine.textContent = 'Libre SSH Agent';
}

void refresh();
