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
import {
  DEFAULT_TIMED_GRANT_MINUTES,
  isTimedGrantMinutes,
  type TimedGrantMinutes,
} from '../../../shared/timed-grant';
import { destinationDisplayLabel } from '../../../shared/destination';
import type {
  RpcRequest,
  RpcResponse,
  SelectionAction,
  SelectionCandidate,
  SelectionView,
} from '../../../shared/protocol';
import { setAccessKeyLabel } from '../../access-key';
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
const keyPicker = byId<HTMLFieldSetElement>('key-picker');
const expiryCountdown = byId('expiry-countdown');
const selectionError = byId('selection-error');
const denyButton = byId<HTMLButtonElement>('deny-button');
const sessionButton = byId<HTMLButtonElement>('session-button');
const timedButton = byId<HTMLButtonElement>('timed-button');
const sendButton = byId<HTMLButtonElement>('send-button');
const selectActions = byId<HTMLElement>('select-actions');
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

function durationLabel(minutes: TimedGrantMinutes): string {
  if (minutes === 60) return '1 hour';
  if (minutes > 60) return `${minutes / 60} hours`;
  return `${minutes} minutes`;
}

function updateTimedLabel(minutes: TimedGrantMinutes): void {
  const duration = durationLabel(minutes);
  setAccessKeyLabel(timedButton, `Send timed: ${duration}`, 't');
  timedButton.setAttribute('aria-label', `Send selected keys to this destination for ${duration}`);
  timedButton.title = `Send selected keys to this destination for ${duration}. Further connections skip the picker and these keys sign without confirmation until the timer ends; password-protected keys still ask for their password when signing.`;
}

async function selectRpc<T>(request: RpcRequest): Promise<T> {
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

function canSelectForDestination(): boolean {
  return Boolean(currentView && !currentView.unbound && currentView.hostFingerprint != null);
}

function updateSendButton(): void {
  const count = selected.size;
  const label = count > 0
    ? `Send ${count} key${count === 1 ? '' : 's'}`
    : 'Send selected keys';
  sendButton.textContent = label;
  sendButton.title = `${label} for this connection and allow them to sign without another confirmation (Enter)`;
  sendButton.disabled = decisionPending || count === 0;
  const destinationDisabled = decisionPending || count === 0 || !canSelectForDestination();
  sessionButton.disabled = destinationDisabled;
  timedButton.disabled = destinationDisabled;
  if (!canSelectForDestination()) {
    sessionButton.title = 'An unidentified client cannot be given a timed or session selection.';
    timedButton.title = 'An unidentified client cannot be given a timed or session selection.';
  } else {
    sessionButton.title = 'Send selected keys to this destination until you lock the vault or restart Chrome. Further connections skip the picker and these keys sign without confirmation until then; password-protected keys still ask for their password when signing.';
  }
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

function timedMinutesForView(): TimedGrantMinutes {
  const minutes = currentView?.selectionTimedMinutes;
  return isTimedGrantMinutes(minutes) ? minutes : DEFAULT_TIMED_GRANT_MINUTES;
}

function renderActive(view: SelectionView): void {
  const isNewRequest = currentView?.requestId !== view.requestId;
  if (isNewRequest) {
    decisionPending = false;
    selected.clear();
    for (const id of view.selectedIds) selected.add(id);
    candidateList.setSelectedIds(selected);
    filterQuery = '';
    filterInput.value = '';
    clearFilterAnnouncement();
  }
  currentView = view;
  loading.hidden = true;
  expired.hidden = true;
  active.hidden = false;

  const isUnbound = view.unbound === true;
  const title = isUnbound ? 'Send keys to this unknown client?' : 'Send keys to this destination?';
  document.title = title;
  dialog.setAttribute('aria-label', title);
  dialog.removeAttribute('aria-labelledby');
  if (!dialog.open) dialog.showModal();
  requestDetails.hidden = isUnbound;
  hostLabel.textContent = destinationDisplayLabel(view.hostLabel, view.hostFingerprint);
  hostFingerprint.textContent = view.hostFingerprint ?? 'Unavailable';
  hostKeyType.textContent = view.hostKeyType ?? 'Unavailable';
  forwardingBadge.hidden = !view.isForwarding;

  selectionWarning.hidden = !view.warning;
  selectionWarning.textContent = view.warning ?? '';

  refreshCandidates({ revealFirstSelected: isNewRequest });

  selectionError.hidden = true;
  selectionError.textContent = '';
  denyButton.disabled = decisionPending;
  updateTimedLabel(timedMinutesForView());
  updateSendButton();

  if (isNewRequest) {
    // Put keyboard navigation and type-ahead to work immediately. The focused
    // key is selected, Space toggles it, and Enter sends the selected keys.
    // With no keys to choose, fall back to Deny.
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

function setDecisionControlsDisabled(disabled: boolean): void {
  denyButton.disabled = disabled;
  sendButton.disabled = disabled || selected.size === 0;
  const destinationDisabled = disabled || selected.size === 0 || !canSelectForDestination();
  sessionButton.disabled = destinationDisabled;
  timedButton.disabled = destinationDisabled;
}

async function decide(action: SelectionAction, keyIds: string[]): Promise<void> {
  const view = currentView;
  if (!view || decisionPending || !requestId) return;
  clearFilterAnnouncement();
  decisionPending = true;
  setDecisionControlsDisabled(true);
  selectionError.hidden = true;
  selectionError.textContent = '';
  const target = view.unbound ? 'this client' : 'this destination';
  const count = keyIds.length;
  const keyText = `${count} key${count === 1 ? '' : 's'}`;
  const minutes = timedMinutesForView();
  liveRegion.textContent = count === 0
    ? `Sending no keys to ${target}.`
    : action === 'send-session'
      ? `Sending ${keyText} to ${target} for this session.`
      : action === 'send-timed'
        ? `Sending ${keyText} to ${target} for ${durationLabel(minutes)}.`
        : `Sending ${keyText} to ${target}.`;
  try {
    await selectRpc<null>({
      type: 'select:decide',
      requestId,
      keyIds,
      action,
      ...(action === 'send-timed' ? { durationMinutes: minutes } : {}),
    });
    window.close();
  } catch (error) {
    decisionPending = false;
    setDecisionControlsDisabled(false);
    const message = error instanceof Error ? error.message : 'The selection could not be delivered.';
    selectionError.textContent = message;
    selectionError.hidden = false;
    liveRegion.textContent = message;
  }
}

function proceed(action: SelectionAction): void {
  const view = currentView;
  if (!view || decisionPending || selected.size === 0) return;
  if (action !== 'send-once' && !canSelectForDestination()) return;
  void decide(action, [...selected]);
}

denyButton.addEventListener('click', () => void decide('send-once', []));
sendButton.addEventListener('click', () => proceed('send-once'));
sessionButton.addEventListener('click', () => proceed('send-session'));
timedButton.addEventListener('click', () => proceed('send-timed'));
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

// Enter always runs the blue primary action (Send once). Esc denies separately.
document.addEventListener('keydown', (event) => {
  if (event.defaultPrevented || event.isComposing) return;
  if (active.hidden || !dialog.open) return;
  if (event.key !== 'Enter' || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  // Suppress every native Enter action, including activating a secondary
  // button.
  event.preventDefault();
  if (decisionPending) return;
  if (selected.size === 0) return;
  proceed('send-once');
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
  if (currentView) void decide('send-once', []);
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
setAccessKeyLabel(sessionButton, 'Send for session', 's');
showLoading();
void init();

async function init(): Promise<void> {
  // Load the persisted order before the first render so the list never flashes
  // in the default order and then jumps.
  sortChoice = await loadSortPreference();
  sortSelect.value = sortChoice;
  await loadState();
}
