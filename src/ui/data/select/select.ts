// Destination key picker. The service worker opened this window because an SSH
// client bound to a server before asking for identities. The page only chooses
// which keys to advertise; the worker verifies the binding, records the choice
// and enforces it again when a signature is requested.

import {
  KEY_PICKER_PREFERENCES_STORAGE_KEY,
  KEY_SORT_OPTIONS,
  arrangeCandidates,
  defaultKeyPickerPreferences,
  isKeySortId,
  parseKeyPickerPreferences,
  type KeyPickerPreferences,
  type KeySortId,
} from '../../../shared/key-picker';
import type { RpcRequest, RpcResponse, SelectionCandidate, SelectionView } from '../../../shared/protocol';
import {
  KEY_LIST_SELECTION_EVENT,
  KeyListView,
  type KeyListSelectionDetail,
} from './key-list-view';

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
const filterInput = byId<HTMLInputElement>('candidate-filter');
const sortSelect = byId<HTMLSelectElement>('candidate-sort');
const candidateSummary = byId<HTMLParagraphElement>('candidate-summary');
const clearFilterButton = byId<HTMLButtonElement>('candidate-clear-filter');
const candidateEmpty = byId<HTMLParagraphElement>('candidate-empty');
const candidateList = byId<KeyListView>('candidate-list');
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
let sortChoice: KeySortId = defaultKeyPickerPreferences().sort;
let filterQuery = '';
let visibleCandidates: SelectionCandidate[] = [];
let filterAnnouncementTimer: ReturnType<typeof setTimeout> | undefined;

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

function announce(text: string): void {
  liveRegion.textContent = text;
}

function clearFilterAnnouncement(): void {
  if (filterAnnouncementTimer === undefined) return;
  clearTimeout(filterAnnouncementTimer);
  filterAnnouncementTimer = undefined;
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
  clearFilterAnnouncement();
  loading.hidden = true;
  active.hidden = true;
  expired.hidden = false;
  expiredMessage.textContent = message;
  ensureDialogOpen('expired-title');
  closeButton.focus();
}

function updateSendButton(): void {
  const count = selected.size;
  sendButton.textContent = count > 0
    ? `Send ${count} key${count === 1 ? '' : 's'}`
    : 'Send selected keys';
  sendButton.disabled = decisionPending || count === 0;
}

function updateCountdown(): void {
  if (!currentView) return;
  const remainingMs = currentView.expiresAt - Date.now();
  const seconds = Math.max(0, Math.ceil(remainingMs / 1000));
  expiryCountdown.textContent = String(seconds);
  const expiryLine = expiryCountdown.closest('p');
  if (expiryLine) expiryLine.classList.toggle('danger-text', seconds <= 10);
}

function populateSortOptions(): void {
  const options = KEY_SORT_OPTIONS.map((option) => {
    const element = document.createElement('option');
    element.value = option.id;
    element.textContent = option.label;
    return element;
  });
  sortSelect.replaceChildren(...options);
}

async function loadSortPreference(): Promise<KeySortId> {
  try {
    const stored = await chrome.storage.local.get(KEY_PICKER_PREFERENCES_STORAGE_KEY);
    return parseKeyPickerPreferences(stored[KEY_PICKER_PREFERENCES_STORAGE_KEY]).sort;
  } catch (error) {
    console.warn('Could not load the key picker sort preference.', error);
    return defaultKeyPickerPreferences().sort;
  }
}

async function persistSortPreference(sort: KeySortId): Promise<void> {
  const preferences: KeyPickerPreferences = { version: 1, sort };
  try {
    await chrome.storage.local.set({ [KEY_PICKER_PREFERENCES_STORAGE_KEY]: preferences });
  } catch (error) {
    console.warn('Could not save the key picker sort preference.', error);
  }
}

function updateCandidateSummary(): void {
  const total = currentView?.candidates.length ?? 0;
  const shown = visibleCandidates.length;
  const filtering = filterQuery.trim().length > 0;
  let summary = filtering
    ? `${shown} of ${total} key${total === 1 ? '' : 's'} shown`
    : `${total} key${total === 1 ? '' : 's'}`;
  const selectedCount = selected.size;
  if (selectedCount > 0) {
    let selectedVisible = 0;
    for (const candidate of visibleCandidates) {
      if (selected.has(candidate.id)) selectedVisible += 1;
    }
    const hidden = selectedCount - selectedVisible;
    summary += ` · ${selectedCount} selected`;
    if (hidden > 0) summary += ` (${hidden} hidden by filter)`;
  }
  candidateSummary.textContent = summary;
  clearFilterButton.hidden = filterQuery.length === 0;
}

function updateSelectionUi(): void {
  updateCandidateSummary();
  updateSendButton();
}

function refreshCandidates(options: { revealFirstSelected?: boolean } = {}): void {
  const view = currentView;
  if (!view) return;
  visibleCandidates = arrangeCandidates(view.candidates, filterQuery, sortChoice);
  candidateList.setVisibleItems(visibleCandidates);
  const hasResults = visibleCandidates.length > 0;
  candidateList.hidden = !hasResults;
  candidateEmpty.hidden = hasResults;
  if (!hasResults) {
    candidateEmpty.textContent = view.candidates.length === 0
      ? 'No keys are available.'
      : 'No keys match this filter.';
  }
  updateSelectionUi();
  if (options.revealFirstSelected && hasResults) {
    requestAnimationFrame(() => candidateList.revealFirstSelected());
  }
}

function announceListStatus(): void {
  if (!currentView) return;
  announce(candidateSummary.textContent ?? '');
}

function scheduleFilterAnnouncement(): void {
  clearFilterAnnouncement();
  filterAnnouncementTimer = setTimeout(() => {
    filterAnnouncementTimer = undefined;
    announceListStatus();
  }, 350);
}

function renderActive(view: SelectionView): void {
  const isNewRequest = currentView?.requestId !== view.requestId;
  currentView = view;
  if (isNewRequest) {
    decisionPending = false;
    selected.clear();
    for (const id of view.selectedIds) selected.add(id);
    candidateList.setSelectedIds(selected);
    filterQuery = '';
    filterInput.value = '';
    clearFilterAnnouncement();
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

  refreshCandidates({ revealFirstSelected: isNewRequest });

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
    // Put keyboard navigation and type-ahead to work immediately. Space
    // toggles a key row and Enter sends the selection. With no keys to choose,
    // fall back to Deny.
    if (visibleCandidates.length > 0) candidateList.focus();
    else denyButton.focus();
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
  clearFilterAnnouncement();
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

function applyFilterFromInput(): void {
  filterQuery = filterInput.value;
  refreshCandidates();
  scheduleFilterAnnouncement();
}

document.addEventListener('keydown', (event) => {
  if (event.defaultPrevented || event.isComposing) return;
  if (active.hidden || !dialog.open) return;
  if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) return;
  if (event.key.toLowerCase() !== 'f') return;
  event.preventDefault();
  filterInput.focus();
  filterInput.select();
}, { capture: true });

// Enter submits from the key list (including its shadow DOM checkboxes) and the
// filter field. Controls with their own Enter action keep their native behavior.
document.addEventListener('keydown', (event) => {
  if (event.defaultPrevented || event.isComposing) return;
  if (active.hidden || !dialog.open) return;
  if (event.key !== 'Enter' || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const path = event.composedPath();
  const fromKeyList = path.includes(candidateList);
  const fromFilter = path.includes(filterInput);
  if (!fromKeyList && !fromFilter) return;
  if (decisionPending || selected.size === 0) return;
  event.preventDefault();
  void decide([...selected]);
});

filterInput.addEventListener('input', applyFilterFromInput);
// Some native search-field actions (Escape, Enter, the built-in clear button)
// fire "search" without a separate "input" event.
filterInput.addEventListener('search', applyFilterFromInput);

sortSelect.addEventListener('change', () => {
  const next = isKeySortId(sortSelect.value) ? sortSelect.value : defaultKeyPickerPreferences().sort;
  if (next === sortChoice) return;
  sortChoice = next;
  refreshCandidates();
  clearFilterAnnouncement();
  const label = KEY_SORT_OPTIONS.find((option) => option.id === sortChoice)?.label ?? sortChoice;
  const summary = candidateSummary.textContent?.trim();
  announce(`Sorted by ${label}${summary ? `. ${summary}` : ''}.`);
  void persistSortPreference(sortChoice);
});

clearFilterButton.addEventListener('click', () => {
  filterQuery = '';
  filterInput.value = '';
  refreshCandidates();
  filterInput.focus();
  clearFilterAnnouncement();
  announceListStatus();
});

candidateList.addEventListener(KEY_LIST_SELECTION_EVENT, (event) => {
  const detail = (event as CustomEvent<KeyListSelectionDetail>).detail;
  if (!detail) return;
  selected.clear();
  for (const id of detail.selectedIds) selected.add(id);
  updateSelectionUi();
});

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

populateSortOptions();
sortSelect.value = sortChoice;
showLoading();
void init();

async function init(): Promise<void> {
  // Load the persisted order before the first render so the list never flashes
  // in the default order and then jumps.
  sortChoice = await loadSortPreference();
  sortSelect.value = sortChoice;
  await loadState();
}
