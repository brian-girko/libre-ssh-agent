// Filtering, sorting, and persisted preferences for the destination key
// picker. Kept free of DOM and Chrome APIs so the behavior can be unit-tested.

import { keyTypeLabel } from './keys';
import type { SelectionCandidate } from './protocol';

export const KEY_PICKER_PREFERENCES_STORAGE_KEY = 'keyPickerPreferences';

export type KeySortId = 'name-asc' | 'name-desc' | 'newest' | 'oldest' | 'type';

export interface KeySortOption {
  id: KeySortId;
  label: string;
}

export const KEY_SORT_OPTIONS: readonly KeySortOption[] = [
  { id: 'name-asc', label: 'Name A–Z' },
  { id: 'name-desc', label: 'Name Z–A' },
  { id: 'newest', label: 'Newest first' },
  { id: 'oldest', label: 'Oldest first' },
  { id: 'type', label: 'Key type' },
];

export interface KeyPickerPreferences {
  version: 1;
  sort: KeySortId;
}

export function defaultKeyPickerPreferences(): KeyPickerPreferences {
  return { version: 1, sort: 'name-asc' };
}

export function isKeySortId(value: unknown): value is KeySortId {
  return typeof value === 'string' && KEY_SORT_OPTIONS.some((option) => option.id === value);
}

export function parseKeyPickerPreferences(value: unknown): KeyPickerPreferences {
  const preferences = defaultKeyPickerPreferences();
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return preferences;
  const raw = value as Record<string, unknown>;
  if (isKeySortId(raw.sort)) preferences.sort = raw.sort;
  return preferences;
}

// Last keys the user sent to each verified destination, keyed by host key
// fingerprint. The picker only uses this to pre-select rows; it never grants
// keys or approves signatures on its own.
export const DESTINATION_KEY_MEMORY_STORAGE_KEY = 'destinationKeyMemory';
export const MAX_REMEMBERED_DESTINATIONS = 200;
const DESTINATION_FINGERPRINT_MAX_LENGTH = 200;
const REMEMBERED_KEY_ID_PATTERN = /^[a-zA-Z0-9-]{1,64}$/;

export interface DestinationKeyMemoryEntry {
  keyIds: string[];
  updatedAt: number;
}

export interface DestinationKeyMemory {
  version: 1;
  destinations: Record<string, DestinationKeyMemoryEntry>;
}

export function defaultDestinationKeyMemory(): DestinationKeyMemory {
  return { version: 1, destinations: {} };
}

function capDestinationKeyMemory(memory: DestinationKeyMemory): DestinationKeyMemory {
  const fingerprints = Object.keys(memory.destinations);
  if (fingerprints.length <= MAX_REMEMBERED_DESTINATIONS) return memory;
  fingerprints.sort((a, b) => memory.destinations[b].updatedAt - memory.destinations[a].updatedAt);
  for (const fingerprint of fingerprints.slice(MAX_REMEMBERED_DESTINATIONS)) {
    delete memory.destinations[fingerprint];
  }
  return memory;
}

export function parseDestinationKeyMemory(value: unknown): DestinationKeyMemory {
  const memory = defaultDestinationKeyMemory();
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return memory;
  const raw = value as Record<string, unknown>;
  if (raw.version !== 1) return memory;
  const entries = raw.destinations;
  if (typeof entries !== 'object' || entries === null || Array.isArray(entries)) return memory;
  for (const [fingerprint, entry] of Object.entries(entries as Record<string, unknown>)) {
    if (fingerprint.length < 1 || fingerprint.length > DESTINATION_FINGERPRINT_MAX_LENGTH) continue;
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) continue;
    const rawEntry = entry as Record<string, unknown>;
    if (!Array.isArray(rawEntry.keyIds)) continue;
    const keyIds: string[] = [];
    for (const id of rawEntry.keyIds) {
      if (typeof id !== 'string' || !REMEMBERED_KEY_ID_PATTERN.test(id) || keyIds.includes(id)) continue;
      keyIds.push(id);
    }
    if (keyIds.length === 0) continue;
    const updatedAt = typeof rawEntry.updatedAt === 'number' && Number.isFinite(rawEntry.updatedAt)
      ? rawEntry.updatedAt
      : 0;
    memory.destinations[fingerprint] = { keyIds, updatedAt };
  }
  return capDestinationKeyMemory(memory);
}

export function withRememberedDestinationKeys(
  memory: DestinationKeyMemory,
  fingerprint: string,
  keyIds: readonly string[],
  updatedAt: number,
): DestinationKeyMemory {
  const uniqueIds = [...new Set(keyIds.filter((id) => REMEMBERED_KEY_ID_PATTERN.test(id)))];
  const next: DestinationKeyMemory = {
    version: 1,
    destinations: { ...memory.destinations },
  };
  if (
    uniqueIds.length > 0 &&
    fingerprint.length >= 1 &&
    fingerprint.length <= DESTINATION_FINGERPRINT_MAX_LENGTH
  ) {
    next.destinations[fingerprint] = { keyIds: uniqueIds, updatedAt };
  }
  return capDestinationKeyMemory(next);
}

// Keys the user chose before may have been deleted or replaced since. Return
// the remembered ones that are still offered, in candidate order.
export function intersectRememberedKeyIds(
  remembered: readonly string[],
  available: readonly string[],
): string[] {
  const keep = new Set(remembered);
  return available.filter((id) => keep.has(id));
}

export function normalizeKeySearch(value: string): string {
  return value
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

export function candidateTypeLabel(candidate: Pick<SelectionCandidate, 'algorithm' | 'rsaBits'>): string {
  const label = keyTypeLabel(candidate.algorithm);
  return candidate.rsaBits ? `${label} ${candidate.rsaBits}-bit` : label;
}

export function tokensFromFilter(query: string): string[] {
  return normalizeKeySearch(query).split(/\s+/).filter(Boolean);
}

export function filterCandidates(
  candidates: readonly SelectionCandidate[],
  query: string,
): SelectionCandidate[] {
  const tokens = tokensFromFilter(query);
  if (tokens.length === 0) return [...candidates];
  return candidates.filter((candidate) => {
    const haystack = normalizeKeySearch([
      candidate.name,
      candidateTypeLabel(candidate),
      candidate.algorithm,
      candidate.fingerprint,
    ].join(' '));
    return tokens.every((token) => haystack.includes(token));
  });
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

function compareIds(a: SelectionCandidate, b: SelectionCandidate): number {
  if (a.id === b.id) return 0;
  return a.id < b.id ? -1 : 1;
}

function compareNames(a: SelectionCandidate, b: SelectionCandidate): number {
  return collator.compare(a.name, b.name) ||
    collator.compare(a.fingerprint, b.fingerprint) ||
    compareIds(a, b);
}

function compareCandidates(a: SelectionCandidate, b: SelectionCandidate, sort: KeySortId): number {
  switch (sort) {
    case 'name-asc':
      return compareNames(a, b);
    case 'name-desc':
      return -collator.compare(a.name, b.name) ||
        collator.compare(a.fingerprint, b.fingerprint) ||
        compareIds(a, b);
    case 'newest':
      return (b.createdAt - a.createdAt) || compareNames(a, b);
    case 'oldest':
      return (a.createdAt - b.createdAt) || compareNames(a, b);
    case 'type':
      return collator.compare(candidateTypeLabel(a), candidateTypeLabel(b)) || compareNames(a, b);
  }
}

export function sortCandidates(
  candidates: readonly SelectionCandidate[],
  sort: KeySortId,
): SelectionCandidate[] {
  return [...candidates].sort((a, b) => compareCandidates(a, b, sort));
}

export function arrangeCandidates(
  candidates: readonly SelectionCandidate[],
  query: string,
  sort: KeySortId,
): SelectionCandidate[] {
  return sortCandidates(filterCandidates(candidates, query), sort);
}
