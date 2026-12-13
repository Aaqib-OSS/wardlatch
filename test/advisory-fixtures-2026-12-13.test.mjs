// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Roadmap step 4 (owner, 13 Dec 2026): an incident's ranges are held to the advisory they were taken from, committed
// under test/support/fixtures/advisories/ as the source published it, so a range that drifts from its source, or a
// source that changes under it, fails here instead of reading as covered. First the twelve single incidents CISA's
// catalog lists that cite a GitHub advisory. Two directions:
//   A. every fixed release the advisories name is in the incident (none of the source's fixes left out);
//   B. every fixed release in the incident comes from an advisory (none made up);
// and every difference is named below with the reason the incident itself gives, so a new one has to be explained.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ADVISORIES, advisoryFiles, advisoryRanges, incidentRanges, nextPatch } from './support/advisory-ranges.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const incident = (id) => JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', `${id}.json`), 'utf8'));

export const HELD = ['gitea-2026-08', 'gpustack-2026-11', 'kestra-2026-09', 'langflow-2026-08', 'litellm-2026-11', 'mlflow-2026-08',
  'ray-2026-08', 'starlette-2026-06', 'strapi-2026-10', 'tomcat-2026-08', 'vite-2026-12', 'wordpress-core-2026-11'];

/** Differences the incident explains in its own text: [incident, version, direction, the words that explain it]. */
const EXPLAINED = [
  ['gpustack-2026-11', '2.2.2', 'A', '2.2.2 (CVE-2026-102894'],             // a later fix, 2.3.1, is the one required
  ['litellm-2026-11', '1.83.10', 'A', 'its version data 1.83.10'],          // the advisory's text says 1.83.11; the later is taken
  ['litellm-2026-11', '1.83.11', 'B', 'the advisory\'s text says fixed in 1.83.11'],
  ['langflow-2026-08', '1.10.1', 'B', 'fixed in 1.10.1'],                   // from GHSA-5wm9-vgmg-cjv6, whose record has no version data
];
const explained = (id, v, dir) => EXPLAINED.find(([i, x, d]) => i === id && x === v && d === dir);

function compare(id) {
  const inc = incident(id);
  const I = incidentRanges(inc);
  const fixed = new Set(), lastAffected = new Set(), introduced = new Set(), files = [];
  for (const ref of [...I.ghsa, ...I.cve]) for (const f of advisoryFiles(ref)) {
    files.push(f.file);
    const r = advisoryRanges(f.body);
    r.fixed.forEach((x) => fixed.add(x)); r.lastAffected.forEach((x) => lastAffected.add(x)); r.introduced.forEach((x) => introduced.add(x));
  }
  const fromSource = new Set([...fixed, ...[...lastAffected].map(nextPatch)]);
  const A = [...fromSource].filter((v) => !I.fixed.has(v) && !explained(id, v, 'A'));
  const B = [...I.fixed].filter((v) => !fromSource.has(v) && !explained(id, v, 'B'));
  const bad = [...I.bad].filter((b) => !introduced.has(b));
  return { inc, files, A, B, bad, fromSource };
}

test('F1 each held incident has its advisory committed, and the fixtures are the sources\' own records', () => {
  for (const id of HELD) assert.ok(compare(id).files.length > 0, `${id}: no advisory committed`);
  for (const f of readdirSync(ADVISORIES)) {
    const b = JSON.parse(readFileSync(join(ADVISORIES, f), 'utf8'));
    assert.ok(!(b.code && b.message), `${f} is an error body, not an advisory`);
    assert.ok(b.id || b.ghsa_id || b.cveMetadata, `${f}: not an OSV, GitHub or CVE record`);
  }
});

test('F2 A: every fixed release an advisory names is in its incident', () => {
  for (const id of HELD) assert.deepEqual(compare(id).A, [], `${id}: the advisory names fixes the incident leaves out`);
});

test('F3 B: every fixed release in an incident comes from its advisory, or the incident says why', () => {
  for (const id of HELD) assert.deepEqual(compare(id).B, [], `${id}: fixes in the incident that no committed advisory names`);
});

test('F4 a release named bad is one the advisory says the flaw was introduced in', () => {
  for (const id of HELD) assert.deepEqual(compare(id).bad, [], id);
});

test('F5 every explained difference is still a difference, and the incident still gives the reason', () => {
  for (const [id, v, dir, words] of EXPLAINED) {
    const { inc, fromSource } = compare(id);
    const I = incidentRanges(inc);
    if (dir === 'A') assert.ok(fromSource.has(v) && !I.fixed.has(v), `${id} ${v}: no longer a difference; remove it from EXPLAINED`);
    else assert.ok(I.fixed.has(v) && !fromSource.has(v), `${id} ${v}: no longer a difference; remove it from EXPLAINED`);
    assert.ok(JSON.stringify(inc).includes(words), `${id}: the reason "${words}" is gone from the incident`);
  }
});

test('F6 mutation: an incident with a fix moved, or a fix dropped, fails A or B', () => {
  const swap = (id, from, to) => {
    const inc = JSON.parse(JSON.stringify(incident(id)).replaceAll(`"${from}"`, `"${to}"`));
    const I = incidentRanges(inc);
    const src = compare(id).fromSource;
    return { A: [...src].filter((v) => !I.fixed.has(v) && !explained(id, v, 'A')), B: [...I.fixed].filter((v) => !src.has(v) && !explained(id, v, 'B')) };
  };
  const m1 = swap('vite-2026-12', '8.2.5', '8.2.6');        // the 8.2 line's fix moved one release
  assert.ok(m1.A.includes('8.2.5') && m1.B.includes('8.2.6'));
  const m2 = swap('mlflow-2026-08', '3.15.0', '3.14.0');    // a fix moved earlier: a false SAFE in waiting
  assert.ok(m2.A.includes('3.15.0') && m2.B.includes('3.14.0'));
  const m3 = swap('wordpress-core-2026-11', '6.9.11', '6.9.10');
  assert.ok(m3.A.includes('6.9.11'));
});
