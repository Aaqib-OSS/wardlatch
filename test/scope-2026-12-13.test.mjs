// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The owner's scope decisions of 13 Dec 2026:
//   1. an Ubuntu kernel flaw with a public exploit is in scope whatever Ubuntu's priority (CVE-2026-143204 was rated
//      medium and so left out of linux-kernel);
//   2. the malicious list never drops a name: its start is a fixed date, not the rolling window;
//   3. the output's footer names wardlatch.tech.
// Each rule is held on the shipped data as well as on the function, so a regenerated file that lost it fails here.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scopeOf, PUBLIC_EXPLOIT } from '../scripts/coverage/ubuntu.mjs';
import { maliciousOf, maliciousSince, MALICIOUS_FLOOR } from '../scripts/coverage/malicious.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');

const kernelRecord = (cve, priority, published = '2026-12-03T10:17:00Z') => ({
  id: `UBUNTU-${cve}`, upstream: [cve], published,
  severity: [{ type: 'Ubuntu', score: priority }],
  affected: [{ package: { name: 'linux', ecosystem: 'Ubuntu:26.04:LTS' } }],
});
const opts = { since: '2026-06-13', kev: new Set() };

test('a medium kernel flaw with a public exploit is in scope; the same flaw without one is not (control)', () => {
  assert.ok(PUBLIC_EXPLOIT.has('CVE-2026-143204'));
  const kept = scopeOf(kernelRecord('CVE-2026-143204', 'medium'), opts);
  assert.equal(kept?.cve, 'CVE-2026-143204');
  assert.equal(kept.kernel, true);
  // control: a medium kernel flaw nobody named stays out, so the rule is the name, not a lowered bar
  assert.equal(scopeOf(kernelRecord('CVE-2026-999001', 'medium'), opts), null);
  // and high still counts without a name
  assert.ok(scopeOf(kernelRecord('CVE-2026-999002', 'high'), opts));
});

test('the public-exploit rule is for the kernel only: a medium desktop-package flaw is not lifted by it', () => {
  const pkg = { ...kernelRecord('CVE-2026-143204', 'medium'), affected: [{ package: { name: 'curl', ecosystem: 'Ubuntu:26.04:LTS' } }] };
  assert.equal(scopeOf(pkg, opts), null);
});

test('every PUBLIC_EXPLOIT entry gives a reason and a source', () => {
  for (const [cve, why] of PUBLIC_EXPLOIT) {
    assert.match(cve, /^CVE-\d{4}-\d{4,}$/);
    assert.match(why, /\(.*(\.[a-z]{2,}\/|vulnrichment).*\)/, `${cve}: no source in "${why}"`);
  }
});

test('the shipped linux-kernel data names CVE-2026-143204', () => {
  const k = read('lib', 'incidents', 'linux-kernel.json');
  assert.ok(k.includes('CVE-2026-143204'));
  assert.match(JSON.parse(k).scope, /exploit code is public/);
});

test('the malicious list starts on a fixed date and does not roll with the window', () => {
  assert.equal(MALICIOUS_FLOOR, '2026-01-01');
  assert.equal(maliciousSince('2026-06-13'), '2026-01-01');
  assert.equal(maliciousSince('2027-06-13'), '2026-01-01');   // a year on, nothing has left
  assert.equal(maliciousSince('2025-09-01'), '2025-09-01');   // a longer window still reaches further back
  const rec = { id: 'MAL-2026-1', published: '2026-02-01T00:00:00Z', affected: [{ package: { ecosystem: 'npm', name: 'left-pad-evil' }, versions: ['1.0.0'] }] };
  assert.ok(maliciousOf(rec, { since: maliciousSince('2026-06-13') }), 'a February record is kept in December');
  // control: the old rolling start drops it, which is the behaviour this replaced
  assert.equal(maliciousOf(rec, { since: '2026-06-13' }), null);
});

test('the shipped malicious-packages data reaches back to the floor', () => {
  const inc = JSON.parse(read('lib', 'incidents', 'malicious-packages.json'));
  assert.equal(inc.generatedFrom.window, '2026-01-01');
  assert.match(inc.title, /since 2026-01-01/);
});

test('the footer names wardlatch.tech, not the old address that now redirects', () => {
  const bin = read('bin', 'wardlatch.mjs');
  assert.ok(bin.includes("Deimos AI LLC · https://wardlatch.tech/'"));
  assert.ok(!bin.includes("Deimos AI LLC · https://www.deimoscore.com/wardlatch/'"));
});
