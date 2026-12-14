// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Roadmap step 3 (owner, 13 Dec 2026): the five sources read as pages or feeds carry a digest of what was read, so
// "a complete read" no longer rests on our word. The control: one changed byte, one page left out, or the same pages
// in another order each give another digest, and a snapshot without a digest is not a complete read.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readDigest, digestProblems, DIGESTED } from '../scripts/coverage/digest.mjs';
import { incomplete } from '../scripts/coverage/check.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SNAP = JSON.parse(readFileSync(join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json'), 'utf8'));
const TODAY = SNAP.read.slice(0, 10);

const digestOf = (pages) => { const d = readDigest(); for (const [u, b] of pages) d.add(u, b); return d.done(); };
const PAGES = [['https://a.example/1', '{"count":3}'], ['https://a.example/2', '<p>CVE-2026-0001</p>']];

test('D1 the same reads give the same digest, and it counts the bodies', () => {
  const a = digestOf(PAGES), b = digestOf(PAGES);
  assert.equal(a.readSha256, b.readSha256);
  assert.equal(a.bodies, 2);
  assert.match(a.readSha256, /^[0-9a-f]{64}$/);
});

test('D2 the control: a changed byte, a page left out, or another order each change the digest', () => {
  const base = digestOf(PAGES).readSha256;
  assert.notEqual(digestOf([PAGES[0], [PAGES[1][0], '<p>CVE-2026-0002</p>']]).readSha256, base, 'one byte');
  assert.notEqual(digestOf([PAGES[0]]).readSha256, base, 'a page left out');
  assert.notEqual(digestOf([PAGES[1], PAGES[0]]).readSha256, base, 'another order');
  assert.notEqual(digestOf([['https://a.example/3', PAGES[0][1]], PAGES[1]]).readSha256, base, 'the same body from another URL');
});

test('D3 the committed snapshot carries a digest for each of the five sources, and the check passes on it', () => {
  for (const id of DIGESTED) {
    const s = SNAP.sources.find((x) => x.id === id);
    assert.deepEqual(digestProblems(s), [], id);
  }
  assert.deepEqual(incomplete(SNAP, TODAY), []);
});

test('D4 mutation: a snapshot with a digest taken away, or a malformed one, is not a complete read', () => {
  for (const id of DIGESTED) {
    for (const change of [(s) => { delete s.readSha256; }, (s) => { s.readSha256 = 'abc'; }, (s) => { s.bodies = 0; }]) {
      const snap = structuredClone(SNAP);
      change(snap.sources.find((x) => x.id === id));
      const why = incomplete(snap, TODAY);
      assert.ok(why.some((w) => w.startsWith(`${id}:`)), `${id}: ${why.join('; ') || 'no reason given'}`);
    }
  }
});

test('D5 every page and feed the refresh reads goes through a digest: no bare getRetry outside the helper', () => {
  const src = readFileSync(join(ROOT, 'scripts', 'coverage', 'refresh.mjs'), 'utf8');
  const bare = src.split('\n').filter((l) => /getRetry\(/.test(l) && !/async function getRetry|readFor = /.test(l));
  assert.deepEqual(bare, []);
});
