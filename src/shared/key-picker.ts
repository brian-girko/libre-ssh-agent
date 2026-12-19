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
