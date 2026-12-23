// Confirmation window UI. Displays exactly one active signing request at a
// time. Decisions are sent to the service worker, which is the enforcement
// point for signing, decryption lifetimes, timeouts, and locking.

import {
  type ConfirmDecision,
  type ConfirmView,
  type RpcRequest,
  type RpcResponse,
} from '../../../shared/protocol';
import {
  DEFAULT_TIMED_GRANT_MINUTES,
  isTimedGrantMinutes,
  type TimedGrantMinutes,
} from '../../../shared/timed-grant';
import { buildKeepassAutomationKey } from '../../../shared/keepass';
import { destinationDisplayLabel } from '../../../shared/destination';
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

const dialog = byId<HTMLDialogElement>('confirm-dialog');
const loading = byId('confirm-loading');
const expired = byId('confirm-expired');
const expiredMessage = byId('expired-message');
const closeButton = byId<HTMLButtonElement>('close-button');
const active = byId('confirm-active');

const queueLabel = byId('queue-label');
const keyName = byId('key-name');
const keyFingerprint = byId('key-fingerprint');
const sigAlgorithm = byId('sig-algorithm');
const hostRow = byId('host-row');
const hostLabel = byId('host-label');
const hostFingerprint = byId('host-fingerprint');
const forwardingNotice = byId('forwarding-notice');
const keyPasswordField = byId('key-password-field');
const keyPasswordInput = byId<HTMLInputElement>('key-password');
const keyPasswordRead = byId<HTMLButtonElement>('key-password-read');
const keyPasswordReadError = byId('key-password-read-error');
const expiryCountdown = byId('expiry-countdown');
const decisionError = byId('decision-error');
const rejectButton = byId<HTMLButtonElement>('reject-button');
const allowOnceButton = byId<HTMLButtonElement>('allow-once-button');
const allowOnceLabel = byId<HTMLSpanElement>('allow-once-label');
const allowSessionButton = byId<HTMLButtonElement>('allow-session-button');
const allowTimedButton = byId<HTMLButtonElement>('allow-timed-button');
const liveRegion = byId('confirm-live');

let currentView: ConfirmView | null = null;
let decisionPending = false;
let loadSequence = 0;
let keepassAvailable = false;
let keepassHelperId: string | null = null;
let keepassProbedId: string | null | undefined = undefined;
let keepassProbeSeq = 0;
let fillGeneration = 0;
let fillController: AbortController | null = null;
let fillStage: 'helper' | null = null;

function durationLabel(minutes: TimedGrantMinutes): string {
  if (minutes === 60) return '1 hour';
  if (minutes > 60) return `${minutes / 60} hours`;
  return `${minutes} minutes`;
}

function shortDurationLabel(minutes: TimedGrantMinutes): string {
  if (minutes === 60) return '1h';
  if (minutes > 60) return `${minutes / 60}h`;
  return `${minutes}m`;
}

function updateTimedDecryptionLabel(minutes: TimedGrantMinutes): void {
  const duration = durationLabel(minutes);
  const shortDuration = shortDurationLabel(minutes);
  setAccessKeyLabel(allowTimedButton, `Timed: ${shortDuration}`, 't');
  allowTimedButton.setAttribute('aria-label', `Decrypt this key for ${duration}`);
  allowTimedButton.title = `Decrypt this key and keep it decrypted for ${duration}. Future signatures still ask for approval but not the password.`;
}

async function confirmRpc<T>(request: RpcRequest): Promise<T> {
  let response: RpcResponse<T> | undefined;
  try {
    response = (await chrome.runtime.sendMessage(request)) as RpcResponse<T> | undefined;
  } catch {
    throw new Error('The extension worker is not reachable.');
  }
  if (!response) throw new Error('The extension worker did not respond.');
  if (!response.ok) {
    const error = new Error(response.error.message);
    (error as Error & { code?: string }).code = response.error.code;
    throw error;
  }
  return response.data;
}

function errorCode(error: unknown): string | null {
  if (error && typeof error === 'object' && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === 'string' ? code : null;
  }
  return null;
}

function errorMessage(error: unknown): string {
  return error instanceof Error && error.message ? error.message : 'Something went wrong. Try again.';
}

function ensureDialogOpen(titleId: string | null): void {
  if (!dialog.open) dialog.showModal();
  if (titleId) dialog.setAttribute('aria-labelledby', titleId);
  else dialog.removeAttribute('aria-labelledby');
}

function setButtonsDisabled(disabled: boolean): void {
  rejectButton.disabled = disabled;
  allowOnceButton.disabled = disabled;
  allowSessionButton.disabled = disabled;
  allowTimedButton.disabled = disabled;
}

function showReadError(message: string): void {
  keyPasswordReadError.textContent = message;
  keyPasswordReadError.hidden = false;
}

function clearReadError(): void {
  keyPasswordReadError.textContent = '';
  keyPasswordReadError.hidden = true;
}

function updateReadUi(): void {
  const view = currentView;
  const show = Boolean(view && view.passphraseProtected && !view.keyPasswordCached && keepassAvailable);
  keyPasswordRead.hidden = !show;
  const busy = fillStage !== null;
  keyPasswordRead.disabled = busy || decisionPending;
  keyPasswordRead.setAttribute('aria-busy', String(busy));
  keyPasswordRead.title = busy ? 'Waiting for KeePassHelper… (K)' : 'Fill from KeePassHelper (K)';
  keyPasswordRead.setAttribute('aria-label', keyPasswordRead.title);
}

function cancelKeyPasswordFill(): void {
  if (fillStage === null && !fillController) return;
  fillGeneration++;
  fillController?.abort();
  fillController = null;
  fillStage = null;
  updateReadUi();
}

async function probeKeepass(): Promise<void> {
  const extensionId = keepassHelperId;
  const sequence = ++keepassProbeSeq;
  if (!extensionId) {
    keepassAvailable = false;
    updateReadUi();
    return;
  }
  const available = await isKeePassHelperAvailable({ extensionId });
  if (sequence !== keepassProbeSeq) return;
  keepassAvailable = available;
  updateReadUi();
}

async function runKeyPasswordFill(): Promise<void> {
  const view = currentView;
  if (!view || !view.passphraseProtected || decisionPending || fillStage) return;

  const extensionId = keepassHelperId;
  if (!extensionId) return;
  const generation = ++fillGeneration;
  const controller = new AbortController();
  fillController = controller;
  clearReadError();

  try {
    fillStage = 'helper';
    updateReadUi();
    const result = await requestKeePassPassword({
      extensionId,
      automationKey: buildKeepassAutomationKey('key', view.keyId),
      instruction: `Search for the entry for SSH key "${view.keyName}" and press Password. This only fills the key password; it does not approve the signing request.`,
      signal: controller.signal,
    });
    if (generation !== fillGeneration) return;

    const current = currentView;
    if (!current || current.requestId !== view.requestId || !current.passphraseProtected) return;

    switch (result.status) {
      case 'password': {
        // Filling is not approval: the user still has to choose an action.
        keyPasswordInput.value = result.password;
        keyPasswordInput.removeAttribute('aria-invalid');
        clearReadError();
        liveRegion.textContent = 'Key password filled from KeePassHelper. Review it, then choose whether to approve.';
        keyPasswordInput.focus();
        break;
      }
      case 'cancelled':
        liveRegion.textContent = 'KeePassHelper request cancelled.';
        break;
      case 'no-password':
        showReadError('KeePassHelper did not return a password. Select an entry and press Password, not Username.');
        break;
      case 'unavailable':
        keepassAvailable = false;
        showReadError('KeePassHelper is not available. Make sure it is installed and enabled.');
        break;
      case 'aborted':
        return;
    }
  } catch (error) {
    if (generation === fillGeneration) showReadError(errorMessage(error));
  } finally {
    if (generation === fillGeneration) {
      fillController = null;
      fillStage = null;
      updateReadUi();
    }
  }
}

function showLoading(): void {
  loading.hidden = false;
  active.hidden = true;
  expired.hidden = true;
  ensureDialogOpen(null);
}

function showExpired(message: string): void {
  cancelKeyPasswordFill();
  currentView = null;
  decisionPending = false;
  loading.hidden = true;
  active.hidden = true;
  expired.hidden = false;
  expiredMessage.textContent = message;
  ensureDialogOpen('expired-title');
  closeButton.focus();
}

function renderActive(view: ConfirmView): void {
  const isNewRequest = currentView?.requestId !== view.requestId;
  const nextKeepassId = typeof view.keepassHelperId === 'string' && view.keepassHelperId
    ? view.keepassHelperId
    : null;
  const keepassIdChanged = nextKeepassId !== keepassProbedId;
  if (isNewRequest || !view.passphraseProtected || keepassIdChanged) cancelKeyPasswordFill();
  currentView = view;
  if (keepassIdChanged) {
    keepassProbedId = nextKeepassId;
    keepassHelperId = nextKeepassId;
    keepassAvailable = false;
    updateReadUi();
    void probeKeepass();
  }
  if (isNewRequest) {
    decisionPending = false;
    clearReadError();
  }
  loading.hidden = true;
  expired.hidden = true;
  active.hidden = false;
  const title = 'Allow signing with this key?';
  document.title = title;
  dialog.setAttribute('aria-label', title);
  dialog.removeAttribute('aria-labelledby');
  if (!dialog.open) dialog.showModal();

  keyName.textContent = view.keyName;
  keyFingerprint.textContent = view.fingerprint || 'Unavailable';
  sigAlgorithm.textContent = view.algorithm;
  if (view.hostFingerprint) {
    hostRow.hidden = false;
    hostLabel.textContent = destinationDisplayLabel(view.hostLabel, view.hostFingerprint);
    hostFingerprint.textContent = view.hostFingerprint;
  } else {
    hostRow.hidden = true;
    hostLabel.textContent = '';
    hostFingerprint.textContent = '';
  }
  forwardingNotice.hidden = !view.isForwarding;
  const needsPassword = view.passphraseProtected && !view.keyPasswordCached;
  keyPasswordField.hidden = !needsPassword;
  if (!needsPassword || isNewRequest) keyPasswordInput.value = '';
  queueLabel.hidden = view.queueLength <= 1;
  queueLabel.textContent = view.queueLength > 1
    ? `1 of ${view.queueLength} waiting`
    : '';

  // The timed/session choices control how long this password-protected key
  // stays decrypted. They are only offered when a password is needed now.
  allowSessionButton.hidden = !needsPassword;
  allowTimedButton.hidden = !needsPassword;
  allowOnceLabel.textContent = needsPassword ? 'Decrypt once' : 'Allow once';
  allowOnceButton.title = needsPassword
    ? 'Decrypt this key for this signature only (Enter)'
    : 'Allow this signature once (Enter)';
  allowOnceButton.setAttribute(
    'aria-label',
    needsPassword ? 'Decrypt this key and sign once' : 'Allow this signature once',
  );
  updateTimedDecryptionLabel(
    isTimedGrantMinutes(view.timedDecryptionMinutes)
      ? view.timedDecryptionMinutes
      : DEFAULT_TIMED_GRANT_MINUTES,
  );
  setButtonsDisabled(decisionPending);
  decisionError.hidden = true;
  decisionError.textContent = '';
  updateReadUi();

  if (isNewRequest) {
    // Password-protected keys start in the password field unless the key is
    // already decrypted for a timer or the session.
    if (needsPassword) keyPasswordInput.focus();
    else allowOnceButton.focus();
  }
  updateCountdown();
}

async function loadState(): Promise<void> {
  const sequence = ++loadSequence;
  let view: ConfirmView | null;
  try {
    view = await confirmRpc<ConfirmView | null>({ type: 'confirm:get-state' });
  } catch (error) {
    if (sequence !== loadSequence) return;
    showExpired(error instanceof Error ? error.message : 'The signing request could not be loaded. Close this window and try again.');
    return;
  }
  if (sequence !== loadSequence) return;
  if (!view) {
    showExpired('This signing request was already handled, expired, or cancelled. You can close this window.');
    return;
  }
  renderActive(view);
}

function updateCountdown(): void {
  if (!currentView) return;
  const remainingMs = currentView.expiresAt - Date.now();
  if (remainingMs <= 0) cancelKeyPasswordFill();
  const seconds = Math.max(0, Math.ceil(remainingMs / 1000));
  expiryCountdown.textContent = String(seconds);
  const expiryLine = expiryCountdown.closest('p');
  if (expiryLine) {
    expiryLine.classList.toggle('danger-text', seconds <= 10);
  }
}

async function decide(decision: ConfirmDecision, durationMinutes?: TimedGrantMinutes): Promise<void> {
  const view = currentView;
  if (!view || decisionPending) return;
  cancelKeyPasswordFill();
  const needsPassword = view.passphraseProtected && !view.keyPasswordCached;
  let keyPassword: string | undefined;
  if (decision !== 'reject' && needsPassword) {
    keyPassword = keyPasswordInput.value;
    if (!keyPassword) {
      decisionError.textContent = 'Enter the key password to sign with this key.';
      decisionError.hidden = false;
      keyPasswordInput.focus();
      return;
    }
  }
  decisionPending = true;
  setButtonsDisabled(true);
  updateReadUi();
  decisionError.hidden = true;
  decisionError.textContent = '';
  liveRegion.textContent = decision === 'reject'
    ? 'Rejecting the signing request.'
    : decision === 'allow-session'
      ? 'Decrypting this key for this session and signing the request.'
      : decision === 'allow-timed' && durationMinutes !== undefined
        ? `Decrypting this key for ${durationLabel(durationMinutes)} and signing the request.`
        : needsPassword
          ? 'Decrypting this key for this signature and signing the request.'
          : 'Signing the request.';
  try {
    await confirmRpc<null>({
      type: 'confirm:decide',
      requestId: view.requestId,
      decision,
      ...(keyPassword !== undefined ? { keyPassword } : {}),
      ...(durationMinutes !== undefined ? { durationMinutes } : {}),
    });
    // The password is transient and cleared as soon as the decision returns.
    keyPasswordInput.value = '';
    // The worker pushes the next request or closes the window. If the window
    // is still here, fetch state as a fallback.
    await loadState();
  } catch (error) {
    decisionPending = false;
    const message = error instanceof Error ? error.message : 'The decision could not be delivered.';
    liveRegion.textContent = message;
    await loadState();
    // If the request is still active, allow another attempt and keep showing
    // the error (loadState's render clears it first).
    if (currentView?.requestId === view.requestId) {
      decisionPending = false;
      setButtonsDisabled(false);
      updateReadUi();
      if (errorCode(error) === 'wrong-passphrase' || errorCode(error) === 'passphrase-required') {
        keyPasswordInput.value = '';
      }
      decisionError.textContent = message;
      decisionError.hidden = false;
      if (currentView?.passphraseProtected && !currentView.keyPasswordCached && decision !== 'reject') keyPasswordInput.focus();
    }
  }
}

keyPasswordRead.addEventListener('click', () => void runKeyPasswordFill());
keyPasswordInput.addEventListener('input', () => {
  cancelKeyPasswordFill();
  clearReadError();
});
rejectButton.addEventListener('click', () => void decide('reject'));
allowOnceButton.addEventListener('click', () => void decide('allow-once'));
allowSessionButton.addEventListener('click', () => void decide('allow-session'));
allowTimedButton.addEventListener('click', () => {
  const minutes = currentView?.timedDecryptionMinutes;
  if (!isTimedGrantMinutes(minutes)) return;
  void decide('allow-timed', minutes);
});
closeButton.addEventListener('click', () => window.close());

// Enter always runs the blue primary action (Allow once). Esc rejects instead.
document.addEventListener('keydown', (event) => {
  if (event.defaultPrevented || event.isComposing) return;
  if (active.hidden || !dialog.open) return;
  if (event.key !== 'Enter' || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  event.preventDefault();
  if (decisionPending) return;
  void decide('allow-once');
});

// Esc or the platform back gesture rejects an active request rather than
// simply dismissing the prompt. With no active request it closes the window.
dialog.addEventListener('cancel', (event) => {
  event.preventDefault();
  if (currentView) void decide('reject');
  else window.close();
});

chrome.runtime.onMessage.addListener((message: unknown) => {
  if (!message || typeof message !== 'object') return;
  const type = (message as { type?: string }).type;
  if (type === 'confirm:state-changed') {
    void loadState();
  } else if (type === 'confirm:close') {
    cancelKeyPasswordFill();
    window.close();
  }
});

window.addEventListener('focus', () => {
  if (!keepassAvailable) void probeKeepass();
});

setInterval(updateCountdown, 250);

showLoading();
void loadState();
