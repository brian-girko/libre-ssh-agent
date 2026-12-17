// Destination key picker. The service worker opened this window because an SSH
// client bound to a server before asking for identities. The page only chooses
// which keys to advertise; the worker verifies the binding, records the choice
// and enforces it again when a signature is requested.

import type { RpcRequest, RpcResponse, SelectionView } from '../../../shared/protocol';

function byId<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing element #${id}`);
  return element as T;
}

const dialog = byId<HTMLDialogElement>('select-dialog');
const loading = byId('select-loading');
const expired = byId('select-expired');
const expiredMessage = byId('expired-message');
const closeButton = byId<HTMLButtonElement>('close-button');
const active = byId('select-active');

const forwardingBadge = byId('forwarding-badge');
const requestDetails = byId<HTMLElement>('request-details');
const hostLabel = byId('host-label');
const hostFingerprint = byId('host-fingerprint');
const hostKeyType = byId('host-key-type');
const selectionWarning = byId('selection-warning');
const candidateList = byId<HTMLUListElement>('candidate-list');
const rememberRow = byId<HTMLLabelElement>('remember-row');
const rememberTitle = byId('remember-title');
const rememberCheckbox = byId<HTMLInputElement>('remember-checkbox');
const expiryCountdown = byId('expiry-countdown');
const selectionError = byId('selection-error');
const denyButton = byId<HTMLButtonElement>('deny-button');
const sendButton = byId<HTMLButtonElement>('send-button');
const liveRegion = byId('select-live');

const requestId = new URLSearchParams(window.location.search).get('request');

let currentView: SelectionView | null = null;
let decisionPending = false;
let loadSequence = 0;
const selected = new Set<string>();

async function selectRpc<T>(request: RpcRequest): Promise<T> {
  let response: RpcResponse<T> | undefined;
  try {
    response = (await chrome.runtime.sendMessage(request)) as RpcResponse<T> | undefined;
  } catch {
    throw new Error('The extension worker is not reachable.');
  }
  if (!response) throw new Error('The extension worker did not respond.');
  if (!response.ok) throw new Error(response.error.message);
  return response.data;
}

function ensureDialogOpen(titleId: string | null): void {
  if (!dialog.open) dialog.showModal();
  if (titleId) dialog.setAttribute('aria-labelledby', titleId);
  else dialog.removeAttribute('aria-labelledby');
}

function showLoading(): void {
  loading.hidden = false;
  active.hidden = true;
  expired.hidden = true;
  ensureDialogOpen(null);
}

function showExpired(message: string): void {
  currentView = null;
  decisionPending = false;
  loading.hidden = true;
  active.hidden = true;
  expired.hidden = false;
  expiredMessage.textContent = message;
  ensureDialogOpen('expired-title');
  closeButton.focus();
}

function updateSendButton(): void {
  sendButton.disabled = decisionPending || selected.size === 0;
}

function updateCountdown(): void {
  if (!currentView) return;
  const remainingMs = currentView.expiresAt - Date.now();
  const seconds = Math.max(0, Math.ceil(remainingMs / 1000));
  expiryCountdown.textContent = String(seconds);
  const expiryLine = expiryCountdown.closest('p');
  if (expiryLine) expiryLine.classList.toggle('danger-text', seconds <= 10);
}

function renderCandidate(key: SelectionView['candidates'][number]): HTMLLIElement {
  const item = document.createElement('li');
  item.className = 'candidate';

  const label = document.createElement('label');
  label.className = 'candidate-label';

  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.value = key.id;
  checkbox.checked = selected.has(key.id);
  checkbox.addEventListener('change', () => {
    if (checkbox.checked) selected.add(key.id);
    else selected.delete(key.id);
    updateSendButton();
  });

  const copy = document.createElement('span');
  copy.className = 'candidate-copy';

  const name = document.createElement('span');
  name.className = 'candidate-name';
  name.textContent = key.name;

  const detail = document.createElement('span');
  detail.className = 'candidate-detail';
  detail.textContent = `${key.algorithm}${key.rsaBits ? ` (${key.rsaBits}-bit)` : ''}`;

  const fingerprint = document.createElement('code');
  fingerprint.className = 'candidate-fingerprint';
  fingerprint.textContent = key.fingerprint;

  copy.append(name, detail, fingerprint);
  label.append(checkbox, copy);
  item.append(label);
  return item;
}

function renderActive(view: SelectionView): void {
  const isNewRequest = currentView?.requestId !== view.requestId;
  currentView = view;
  if (isNewRequest) {
    decisionPending = false;
    selected.clear();
    for (const id of view.selectedIds) selected.add(id);
  }
  loading.hidden = true;
  expired.hidden = true;
  active.hidden = false;

  const label = view.hostLabel?.trim();
  const isUnbound = view.unbound === true;
  const title = isUnbound ? 'Send keys to this unknown client?' : 'Send keys to this destination?';
  document.title = title;
  dialog.setAttribute('aria-label', title);
  dialog.removeAttribute('aria-labelledby');
  if (!dialog.open) dialog.showModal();
  requestDetails.hidden = isUnbound;
  hostLabel.textContent = label && label.length > 0 ? label : 'Unrecognized host';
  hostFingerprint.textContent = view.hostFingerprint ?? 'Unavailable';
  hostKeyType.textContent = view.hostKeyType ?? 'Unavailable';
  forwardingBadge.hidden = !view.isForwarding;

  selectionWarning.hidden = !view.warning;
  selectionWarning.textContent = view.warning ?? '';

  const candidateItems = view.candidates.map((key) => renderCandidate(key));
  candidateList.replaceChildren(...candidateItems);
  const firstSelected = candidateItems.find((item) =>
    item.querySelector<HTMLInputElement>('input[type="checkbox"]')?.checked
  );
  if (firstSelected) {
    // Remembered destinations preselect keys; bring the first one into view
    // after the list has been laid out in the open dialog.
    requestAnimationFrame(() => {
      firstSelected.scrollIntoView({ block: 'center', inline: 'nearest' });
    });
  }

  // Remembering only makes sense when the binding was verified.
  const canRemember = !isUnbound && view.hostFingerprint != null;
  rememberRow.hidden = !canRemember;
  if (canRemember) {
    rememberTitle.textContent = view.firstContact
      ? 'This destination isn\'t remembered yet'
      : 'Remembered destination';
    rememberCheckbox.title = view.firstContact
      ? 'Tick to save the keys you pick for this exact host key; otherwise you will be asked again next time.'
      : 'Tick to update what this host gets in the future.';
  }
  rememberCheckbox.checked = isUnbound ? false : view.rememberDefault;

  selectionError.hidden = true;
  selectionError.textContent = '';
  denyButton.disabled = decisionPending;
  updateSendButton();

  if (isNewRequest) {
    // Deny is the safe default; a stray Enter must not send keys.
    denyButton.focus();
  }
  updateCountdown();
}

async function loadState(): Promise<void> {
  const sequence = ++loadSequence;
  if (!requestId) {
    showExpired('This window was opened without a destination request. Close it and try again.');
    return;
  }
  let view: SelectionView | null;
  try {
    view = await selectRpc<SelectionView | null>({ type: 'select:get-state', requestId });
  } catch (error) {
    if (sequence !== loadSequence) return;
    showExpired(error instanceof Error ? error.message : 'The destination request could not be loaded. Close this window and try again.');
    return;
  }
  if (sequence !== loadSequence) return;
  if (!view) {
    showExpired('This destination prompt was already handled, expired, or cancelled. You can close this window.');
    return;
  }
  renderActive(view);
}

async function decide(keyIds: string[]): Promise<void> {
  const view = currentView;
  if (!view || decisionPending || !requestId) return;
  decisionPending = true;
  denyButton.disabled = true;
  sendButton.disabled = true;
  selectionError.hidden = true;
  selectionError.textContent = '';
  const target = view.unbound ? 'this client' : 'this destination';
  liveRegion.textContent = keyIds.length === 0
    ? `Sending no keys to ${target}.`
    : `Sending ${keyIds.length} key${keyIds.length === 1 ? '' : 's'} to ${target}.`;
  try {
    await selectRpc<null>({
      type: 'select:decide',
      requestId,
      keyIds,
      remember: view.hostFingerprint != null && rememberCheckbox.checked,
    });
    window.close();
  } catch (error) {
    decisionPending = false;
    denyButton.disabled = false;
    updateSendButton();
    const message = error instanceof Error ? error.message : 'The selection could not be delivered.';
    selectionError.textContent = message;
    selectionError.hidden = false;
    liveRegion.textContent = message;
  }
}

denyButton.addEventListener('click', () => void decide([]));
sendButton.addEventListener('click', () => void decide([...selected]));
closeButton.addEventListener('click', () => window.close());

// Esc denies the request rather than silently dismissing it.
dialog.addEventListener('cancel', (event) => {
  event.preventDefault();
  if (currentView) void decide([]);
  else window.close();
});

chrome.runtime.onMessage.addListener((message: unknown) => {
  if (!message || typeof message !== 'object') return;
  const data = message as { type?: string; requestId?: string };
  if (data.type === 'select:close' && data.requestId === requestId) {
    window.close();
  }
});

setInterval(updateCountdown, 250);

showLoading();
void loadState();
