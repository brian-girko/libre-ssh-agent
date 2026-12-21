// Destination key picker selection: replace, toggle, and range behavior.

import test from 'node:test';
import assert from 'node:assert/strict';
import { updateKeySelection } from '../src/ui/data/select/key-selection';

const visibleIds = ['a', 'b', 'c', 'd'];

test('plain selection replaces the selection and moves the anchor', () => {
  assert.deepEqual(updateKeySelection({
    selectedIds: ['a', 'hidden'],
    visibleIds,
    anchorId: 'a',
    targetId: 'c',
    mode: 'replace',
  }), { selectedIds: ['c'], anchorId: 'c' });
});

test('toggle adds and removes a key without dropping hidden selections', () => {
  assert.deepEqual(updateKeySelection({
    selectedIds: ['hidden', 'a'],
    visibleIds,
    anchorId: 'a',
    targetId: 'c',
    mode: 'toggle',
  }), { selectedIds: ['hidden', 'a', 'c'], anchorId: 'c' });

  assert.deepEqual(updateKeySelection({
    selectedIds: ['hidden', 'a', 'c'],
    visibleIds,
    anchorId: 'c',
    targetId: 'a',
    mode: 'toggle',
  }), { selectedIds: ['hidden', 'c'], anchorId: 'a' });
});

test('range selection follows visible order in either direction and keeps the anchor', () => {
  assert.deepEqual(updateKeySelection({
    selectedIds: ['hidden'],
    visibleIds,
    anchorId: 'a',
    targetId: 'c',
    mode: 'range',
  }), { selectedIds: ['a', 'b', 'c'], anchorId: 'a' });

  assert.deepEqual(updateKeySelection({
    selectedIds: ['a'],
    visibleIds,
    anchorId: 'c',
    targetId: 'a',
    mode: 'range',
  }), { selectedIds: ['a', 'b', 'c'], anchorId: 'c' });
});

test('additive range selection keeps existing selections and adds the range', () => {
  assert.deepEqual(updateKeySelection({
    selectedIds: ['hidden', 'a'],
    visibleIds,
    anchorId: 'a',
    targetId: 'c',
    mode: 'add-range',
  }), { selectedIds: ['hidden', 'a', 'b', 'c'], anchorId: 'a' });
});

test('range selection without a visible anchor starts at the clicked key', () => {
  assert.deepEqual(updateKeySelection({
    selectedIds: ['a', 'hidden'],
    visibleIds,
    anchorId: null,
    targetId: 'c',
    mode: 'range',
  }), { selectedIds: ['c'], anchorId: 'c' });

  assert.deepEqual(updateKeySelection({
    selectedIds: ['a', 'hidden'],
    visibleIds,
    anchorId: 'hidden',
    targetId: 'c',
    mode: 'range',
  }), { selectedIds: ['c'], anchorId: 'c' });
});

test('range selection ignores targets that are not visible', () => {
  assert.deepEqual(updateKeySelection({
    selectedIds: ['a'],
    visibleIds,
    anchorId: 'a',
    targetId: 'hidden',
    mode: 'range',
  }), { selectedIds: ['a'], anchorId: 'a' });
});
