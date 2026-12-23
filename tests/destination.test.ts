import test from 'node:test';
import assert from 'node:assert/strict';
import { destinationDisplayLabel } from '../src/shared/destination';

test('destination labels distinguish named, unnamed verified, and unidentified clients', () => {
  assert.equal(destinationDisplayLabel('Build server', 'SHA256:abc'), 'Build server');
  assert.equal(destinationDisplayLabel('  Build server  ', 'SHA256:abc'), 'Build server');
  assert.equal(destinationDisplayLabel(null, 'SHA256:abc'), 'Verified destination (unnamed)');
  assert.equal(destinationDisplayLabel('', 'SHA256:abc'), 'Verified destination (unnamed)');
  assert.equal(destinationDisplayLabel(null, null), 'Unidentified client');
  assert.equal(destinationDisplayLabel('', null), 'Unidentified client');
});
