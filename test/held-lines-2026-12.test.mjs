// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// An incident's lines are held until its rows pass the receipt check (bin/wardlatch.mjs finish()). Up to 1.0.0 a SAFE
// line whose receipt failed was printed and then withdrawn by a correction line further down (contract R5 on a Mac with
// Docker Desktop, 10 Dec 2026). Here every all-clear's receipt is spoiled AFTER safe() has checked it, in a copy of the
// code, and the text must print each of those rows once, as UNKNOWN with its reason, and never as SAFE.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CHECKED = 'return unchecked(row).length ? { ...rest, ...withdrawn(row) } : row;';
const PLANTED = 'planted, not a place';

/** A copy of bin/, lib/ and package.json; `spoil` makes every SAFE that safe() passes leave it with a receipt entry
 *  that is neither a place nor declared, which only the check at the end of the incident can catch. */
function copy(spoil) {
  const d = mkdtempSync(join(tmpdir(), 'wardlatch-held-'));
  for (const p of ['bin', 'lib', 'package.json']) cpSync(join(ROOT, p), join(d, p), { recursive: true });
  if (spoil) {
    const f = join(d, 'lib', 'report.mjs'), s = readFileSync(f, 'utf8');
    assert.ok(s.includes(CHECKED), 'the planted mutation\'s text is in lib/report.mjs');
    writeFileSync(f, s.replace(CHECKED, `return { ...row, searched: [...row.searched, '${PLANTED}'] };`));
  }
  return d;
}
const run = (d, args) => {
  const home = mkdtempSync(join(tmpdir(), 'wardlatch-held-home-')), empty = mkdtempSync(join(tmpdir(), 'wardlatch-held-paths-'));
  const r = spawnSync(process.execPath, [join(d, 'bin', 'wardlatch.mjs'), '--incident', 'identity-headers-2026-10', '--paths', empty, ...args],
    { encoding: 'utf8', env: { HOME: home, PATH: '/usr/bin:/bin', LANG: 'C' }, cwd: home, timeout: 120000 });
  return { code: r.status, out: r.stdout ?? '', err: r.stderr ?? '' };
};
const statusLines = (out, s) => out.split('\n').filter((l) => new RegExp(`^${s} {2,}`).test(l));

test('H1 control: the unspoiled copy prints at least one SAFE line for this incident (the test can see a SAFE)', () => {
  const r = run(copy(false), []);
  assert.ok(statusLines(r.out, 'SAFE').length >= 1, `no SAFE line to spoil:\n${r.out}`);
});

test('H2 a SAFE whose receipt fails is printed once, as UNKNOWN with its reason: never SAFE, never withdrawn', () => {
  const clean = run(copy(false), []), d = copy(true), r = run(d, []), j = run(d, ['--json']);
  const n = statusLines(clean.out, 'SAFE').length;
  assert.deepEqual(statusLines(r.out, 'SAFE'), [], `a SAFE line was printed:\n${r.out}`);
  assert.doesNotMatch(r.out, /withdrawn/, 'a correction line was printed instead of the line itself');
  assert.equal(statusLines(r.out, 'UNKNOWN').length, statusLines(clean.out, 'UNKNOWN').length + n, 'each spoiled SAFE is one UNKNOWN line');
  const lines = r.out.split('\n');
  for (const [i, l] of lines.entries()) if (/^UNKNOWN {2,}/.test(l) && !statusLines(clean.out, 'UNKNOWN').includes(l)) assert.match(lines[i + 1], new RegExp(PLANTED), `the reason is not under ${l}`);
  assert.match(r.out, new RegExp(`^0 safe · 0 exposed · ${statusLines(r.out, 'UNKNOWN').length} could not be tested`, 'm'));
  assert.equal(r.code, 2);
  assert.equal(JSON.parse(j.out).results.filter((x) => x.status === 'SAFE').length, 0);
});

test('H3 a crash while an incident\'s lines are held prints them first, then the crash line, and exits 2', () => {
  const d = copy(false), f = join(d, 'lib', 'report.mjs'), s = readFileSync(f, 'utf8');
  const head = 'export function withdrawUnreceipted(rows) {';
  assert.ok(s.includes(head));
  writeFileSync(f, s.replace(head, `${head}\n  if (rows.length) throw new Error('planted crash');`));   // runs inside finish(), lines held
  const clean = run(copy(false), []), r = run(d, []);
  const safeLines = statusLines(clean.out, 'SAFE');
  assert.ok(safeLines.length >= 1);
  for (const l of safeLines) assert.ok(r.out.includes(l), `a held line was lost to the crash: ${l}\n${r.out}`);
  assert.match(r.err, /Wardlatch stopped on an error.*planted crash/);
  assert.equal(r.code, 2);
});
