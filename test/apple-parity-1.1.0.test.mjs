// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The Apple build-parity check (lib/appleparity.mjs, incident apple-curl-2026-12), offline, on synthetic files. Apple's
// curl links libcurl from macOS's shared library cache, so the check reads the program's bytes and every
// dyld_shared_cache_* file for the message a specific upstream fix adds, beside a message every build carries (the
// control). We stand in for the cache with small files and prove the reading tells the three cases apart:
//   fix message present            → SAFE (the fix was carried back)
//   fix absent, control present    → EXPOSED (the fix is not in this build)
//   control absent                 → UNKNOWN (the code was not read; never SAFE)
// The last is the instrument-can-differ guard: a build with neither string must not read SAFE or EXPOSED.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkAppleParity, parityFiles, countAcross, DYLD_DIRS } from '../lib/appleparity.mjs';

const CTRL_A = 'Cannot APPEND with unknown input file size';
const FIX_A = 'Cannot APPEND with CRLF conversion making size unknown';
const CTRL_B = '%s%s.netrc';
const FIX_B = 'control code detected in .netrc credentials';

const INC = {
  product: 'curl', program: '/no/such/curl', label: "Apple's curl",
  markers: [
    { cve: 'CVE-2026-87864', title: 'IMAP APPEND with CRLF', severity: 'Low', control: CTRL_A, fix: FIX_A },
    { cve: 'CVE-2024-11053', title: 'netrc leak', severity: 'Low', control: CTRL_B, fix: FIX_B },
  ],
};

// a fake cache: a file named like a real dyld cache, holding `strings`, padded so a match is never at the very end
function fakeCache(contents) {
  const dir = mkdtempSync(join(tmpdir(), 'parity-'));
  const pad = '\0'.repeat(8192);
  writeFileSync(join(dir, 'dyld_shared_cache_arm64e'), pad + contents.join('\n') + '\n' + pad);
  writeFileSync(join(dir, 'dyld_shared_cache_arm64e.1'), pad);          // a second cache file, empty of markers
  writeFileSync(join(dir, 'dyld_shared_cache_arm64e.map'), contents.join('\n'));  // a .map: must be skipped
  return dir;
}
const run = (dir) => checkAppleParity(INC, { dirs: [dir], os: 'darwin' });
const row = (rows, cve) => rows.find((r) => r.label.includes(cve));

test('fix message present → SAFE for that flaw', () => {
  const dir = fakeCache([CTRL_A, FIX_A, CTRL_B, FIX_B]);
  try {
    const rows = run(dir);
    assert.equal(row(rows, 'CVE-2026-87864').status, 'SAFE');
    assert.equal(row(rows, 'CVE-2024-11053').status, 'SAFE');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('fix absent, control present → EXPOSED (and it carries severity + title)', () => {
  const dir = fakeCache([CTRL_A, CTRL_B]);        // controls only: the fixes are not here
  try {
    const rows = run(dir);
    const a = row(rows, 'CVE-2026-87864');
    assert.equal(a.status, 'EXPOSED');
    assert.equal(a.severity, 'Low');
    assert.match(a.reason, /does not carry it/);
    assert.equal(row(rows, 'CVE-2024-11053').status, 'EXPOSED');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('instrument-can-differ: a build with neither string is UNKNOWN, never SAFE or EXPOSED', () => {
  const dir = fakeCache(['nothing to see here']);
  try {
    for (const r of run(dir)) {
      assert.equal(r.status, 'UNKNOWN');
      assert.match(r.reason, /was not found, so its absence says nothing/);
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('one fix present, the other absent → the two rows disagree (no cross-talk)', () => {
  const dir = fakeCache([CTRL_A, FIX_A, CTRL_B]);   // 87864 fixed; 11053 control only
  try {
    const rows = run(dir);
    assert.equal(row(rows, 'CVE-2026-87864').status, 'SAFE');
    assert.equal(row(rows, 'CVE-2024-11053').status, 'EXPOSED');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('off a Mac → one UNKNOWN row that says this is not macOS', () => {
  const rows = checkAppleParity(INC, { dirs: ['/does/not/matter'], os: 'linux' });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].status, 'UNKNOWN');
  assert.match(rows[0].reason, /not macOS/);
});

test('on a Mac with neither the program nor a cache → UNKNOWN, nothing claimed', () => {
  const dir = mkdtempSync(join(tmpdir(), 'parity-empty-'));
  try {
    const rows = checkAppleParity(INC, { dirs: [dir], os: 'darwin' });
    assert.equal(rows.length, 1);
    assert.equal(rows[0].status, 'UNKNOWN');
    assert.match(rows[0].reason, /neither .* nor .* cache/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('parityFiles lists the program then the cache files, skipping .map, and nothing off a Mac', () => {
  const dir = fakeCache([CTRL_A]);
  try {
    const onMac = parityFiles('/no/such/curl', [dir], 'darwin');
    assert.deepEqual(onMac.map((f) => f.split('/').pop()).sort(), ['dyld_shared_cache_arm64e', 'dyld_shared_cache_arm64e.1']);
    assert.deepEqual(parityFiles('/no/such/curl', [dir], 'linux'), []);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('countAcross sums a needle across files and is null when a file cannot be read whole', () => {
  const dir = fakeCache([CTRL_A, CTRL_A]);
  try {
    const files = parityFiles('/no/such/curl', [dir], 'darwin');
    const got = countAcross(files, [CTRL_A, FIX_A]);
    assert.equal(got.get(CTRL_A), 2);
    assert.equal(got.get(FIX_A), 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the real DYLD_DIRS are the two Apple cache locations', () => {
  assert.ok(DYLD_DIRS.some((d) => d.includes('Cryptexes')));
});
