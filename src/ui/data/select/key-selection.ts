// Selection math for the destination key picker. Kept separate from the custom
// element so click modifiers and range selection can be unit tested.

export type KeySelectionMode = 'replace' | 'toggle' | 'range' | 'add-range';

export interface KeySelectionUpdate {
  selectedIds: string[];
  anchorId: string;
}

export function updateKeySelection(options: {
  selectedIds: Iterable<string>;
  visibleIds: readonly string[];
  anchorId: string | null;
  targetId: string;
  mode: KeySelectionMode;
}): KeySelectionUpdate {
  const { selectedIds, visibleIds, anchorId, targetId, mode } = options;
  const current = new Set(selectedIds);

  if (mode === 'replace') {
    return { selectedIds: [targetId], anchorId: targetId };
  }

  if (mode === 'toggle') {
    if (current.has(targetId)) current.delete(targetId);
    else current.add(targetId);
    return { selectedIds: [...current], anchorId: targetId };
  }

  const targetIndex = visibleIds.indexOf(targetId);
  if (targetIndex < 0) return { selectedIds: [...current], anchorId: anchorId ?? targetId };

  const anchorIndex = anchorId ? visibleIds.indexOf(anchorId) : -1;
  const rangeAnchorId = anchorIndex >= 0 && anchorId ? anchorId : targetId;
  const rangeAnchorIndex = anchorIndex >= 0 ? anchorIndex : targetIndex;
  const start = Math.min(rangeAnchorIndex, targetIndex);
  const end = Math.max(rangeAnchorIndex, targetIndex);
  const range = visibleIds.slice(start, end + 1);

  if (mode === 'range') {
    return { selectedIds: range, anchorId: rangeAnchorId };
  }

  for (const id of range) current.add(id);
  return { selectedIds: [...current], anchorId: rangeAnchorId };
}
