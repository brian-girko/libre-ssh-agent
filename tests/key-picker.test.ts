// Destination key picker: filter matching, deterministic sorting, and saved
// sort preference validation.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KEY_SORT_OPTIONS,
  MAX_REMEMBERED_DESTINATIONS,
  arrangeCandidates,
  candidateTypeLabel,
  defaultDestinationKeyMemory,
  defaultKeyPickerPreferences,
  filterCandidates,
  intersectRememberedKeyIds,
  parseDestinationKeyMemory,
  parseKeyPickerPreferences,
  sortCandidates,
  withRememberedDestinationKeys,
} from '../src/shared/key-picker';
import type { SelectionCandidate } from '../src/shared/protocol';

function candidate(
  overrides: Partial<SelectionCandidate> & Pick<SelectionCandidate, 'id' | 'name'>,
): SelectionCandidate {
  return {
    algorithm: 'ssh-ed25519',
    fingerprint: `SHA256:${overrides.id}`,
    createdAt: 100,
    passphraseProtected: false,
    ...overrides,
  };
}

const candidates: SelectionCandidate[] = [
  candidate({
    id: 'deploy',
    name: 'Café deploy',
    algorithm: 'ssh-rsa',
    rsaBits: 4096,
    fingerprint: 'SHA256:deployfingerprint',
    createdAt: 300,
  }),
  candidate({
    id: 'github-work',
    name: 'GitHub work',
    fingerprint: 'SHA256:githubworkfingerprint',
    createdAt: 100,
  }),
  candidate({
    id: 'github-personal',
    name: 'GitHub personal',
    fingerprint: 'SHA256:githubpersonalfingerprint',
    createdAt: 200,
  }),
  candidate({
    id: 'server',
    name: 'Prod server 10',
    algorithm: 'ecdsa-sha2-nistp384',
    fingerprint: 'SHA256:serverfingerprint',
    createdAt: 400,
  }),
  candidate({
    id: 'server-2',
    name: 'Prod server 2',
    fingerprint: 'SHA256:server2fingerprint',
    createdAt: 200,
  }),
];

function ids(items: SelectionCandidate[]): string[] {
  return items.map((item) => item.id);
}

test('key picker preferences default to name ascending and reject invalid values', () => {
  assert.deepEqual(defaultKeyPickerPreferences(), { version: 1, sort: 'name-asc' });
  assert.deepEqual(parseKeyPickerPreferences(undefined), { version: 1, sort: 'name-asc' });
  assert.deepEqual(parseKeyPickerPreferences(null), { version: 1, sort: 'name-asc' });
  assert.deepEqual(parseKeyPickerPreferences([]), { version: 1, sort: 'name-asc' });
  assert.deepEqual(parseKeyPickerPreferences({ sort: 'alphabetical' }), { version: 1, sort: 'name-asc' });
  assert.deepEqual(parseKeyPickerPreferences({ sort: 'newest' }), { version: 1, sort: 'newest' });
  assert.deepEqual(
    KEY_SORT_OPTIONS.map((option) => option.id),
    ['name-asc', 'name-desc', 'newest', 'oldest', 'type'],
  );
});

test('filter matches names, key types, and fingerprints case- and accent-insensitively', () => {
  assert.deepEqual(ids(filterCandidates(candidates, '  ')), ids(candidates));
  assert.deepEqual(ids(filterCandidates(candidates, 'cafe')), ['deploy']);
  assert.deepEqual(ids(filterCandidates(candidates, 'GITHUB WORK')), ['github-work']);
  assert.deepEqual(ids(filterCandidates(candidates, 'rsa 4096')), ['deploy']);
  assert.deepEqual(ids(filterCandidates(candidates, 'ecdsa p-384')), ['server']);
  assert.deepEqual(ids(filterCandidates(candidates, 'ssh-ed25519')), ['github-work', 'github-personal', 'server-2']);
  assert.deepEqual(ids(filterCandidates(candidates, 'serverfingerprint')), ['server']);
  assert.deepEqual(ids(filterCandidates(candidates, 'github fingerprint')), ['github-work', 'github-personal']);
  assert.deepEqual(ids(filterCandidates(candidates, 'github missing')), []);
});

test('candidate type labels include RSA modulus size', () => {
  assert.equal(candidateTypeLabel({ algorithm: 'ssh-ed25519' }), 'Ed25519');
  assert.equal(candidateTypeLabel({ algorithm: 'ecdsa-sha2-nistp384' }), 'ECDSA P-384');
  assert.equal(candidateTypeLabel({ algorithm: 'ssh-rsa', rsaBits: 3072 }), 'RSA 3072-bit');
  assert.equal(candidateTypeLabel({ algorithm: 'ssh-rsa' }), 'RSA');
});

test('name sorting is natural, reversible, and deterministic for duplicate names', () => {
  assert.deepEqual(ids(sortCandidates(candidates, 'name-asc')), [
    'deploy',
    'github-personal',
    'github-work',
    'server-2',
    'server',
  ]);
  assert.deepEqual(ids(sortCandidates(candidates, 'name-desc')), [
    'server',
    'server-2',
    'github-work',
    'github-personal',
    'deploy',
  ]);

  const duplicates = [
    candidate({ id: 'b', name: 'Same', fingerprint: 'SHA256:b' }),
    candidate({ id: 'a', name: 'same', fingerprint: 'SHA256:a' }),
    candidate({ id: 'c', name: 'Same', fingerprint: 'SHA256:c' }),
  ];
  assert.deepEqual(ids(sortCandidates(duplicates, 'name-asc')), ['a', 'b', 'c']);
  assert.deepEqual(ids(sortCandidates(duplicates, 'name-desc')), ['a', 'b', 'c']);
});

test('date sorting compares timestamps and breaks ties by name', () => {
  assert.deepEqual(ids(sortCandidates(candidates, 'newest')), [
    'server',
    'deploy',
    'github-personal',
    'server-2',
    'github-work',
  ]);
  assert.deepEqual(ids(sortCandidates(candidates, 'oldest')), [
    'github-work',
    'github-personal',
    'server-2',
    'deploy',
    'server',
  ]);
});

test('key type sorting groups by type and orders names within a group', () => {
  assert.deepEqual(ids(sortCandidates(candidates, 'type')), [
    'server',
    'github-personal',
    'github-work',
    'server-2',
    'deploy',
  ]);
});

test('arrange applies the filter before sorting', () => {
  assert.deepEqual(ids(arrangeCandidates(candidates, 'github', 'name-desc')), [
    'github-work',
    'github-personal',
  ]);
  assert.deepEqual(ids(arrangeCandidates(candidates, 'github', 'oldest')), [
    'github-work',
    'github-personal',
  ]);
  assert.deepEqual(arrangeCandidates(candidates, 'nothing', 'newest'), []);
  // Inputs are not mutated.
  assert.equal(candidates[0].id, 'deploy');
});

test('destination key memory rejects invalid values and filters malformed entries', () => {
  const empty = { version: 1, destinations: {} };
  assert.deepEqual(defaultDestinationKeyMemory(), empty);
  assert.deepEqual(parseDestinationKeyMemory(undefined), empty);
  assert.deepEqual(parseDestinationKeyMemory(null), empty);
  assert.deepEqual(parseDestinationKeyMemory([]), empty);
  assert.deepEqual(parseDestinationKeyMemory({ version: 2, destinations: { 'SHA256:host': { keyIds: ['key-a'] } } }), empty);
  assert.deepEqual(parseDestinationKeyMemory({ version: 1, destinations: [] }), empty);
  const parsed = parseDestinationKeyMemory({
    version: 1,
    destinations: {
      'SHA256:host': { keyIds: ['key-a', 'key-a', 'bad id', 7], updatedAt: 50 },
      '': { keyIds: ['key-b'], updatedAt: 20 },
      'SHA256:empty': { keyIds: [], updatedAt: 30 },
      'SHA256:broken': 'nope',
    },
  });
  assert.deepEqual(parsed.destinations, {
    'SHA256:host': { keyIds: ['key-a'], updatedAt: 50 },
  });
});

test('remembered destination keys update one destination and keep the newest entries', () => {
  let memory = defaultDestinationKeyMemory();
  memory = withRememberedDestinationKeys(memory, 'SHA256:a', ['k1', 'k2', 'k1'], 10);
  memory = withRememberedDestinationKeys(memory, 'SHA256:b', ['k3'], 20);
  assert.deepEqual(memory.destinations['SHA256:a'], { keyIds: ['k1', 'k2'], updatedAt: 10 });
  assert.deepEqual(memory.destinations['SHA256:b'], { keyIds: ['k3'], updatedAt: 20 });
  memory = withRememberedDestinationKeys(memory, 'SHA256:a', ['k2'], 30);
  assert.deepEqual(memory.destinations['SHA256:a'], { keyIds: ['k2'], updatedAt: 30 });
  for (let i = 0; i < MAX_REMEMBERED_DESTINATIONS + 5; i += 1) {
    memory = withRememberedDestinationKeys(memory, `SHA256:dest-${i}`, [`key-${i}`], 100 + i);
  }
  assert.equal(Object.keys(memory.destinations).length, MAX_REMEMBERED_DESTINATIONS);
  assert.equal(memory.destinations['SHA256:a'], undefined, 'older entries are dropped first');
  assert.ok(memory.destinations[`SHA256:dest-${MAX_REMEMBERED_DESTINATIONS - 1}`]);
});

test('remembered keys are intersected with currently available candidates', () => {
  assert.deepEqual(intersectRememberedKeyIds(['k1', 'gone', 'k2'], ['k3', 'k2', 'k1']), ['k2', 'k1']);
  assert.deepEqual(intersectRememberedKeyIds([], ['k1']), []);
});
