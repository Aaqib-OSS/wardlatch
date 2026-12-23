// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
//
// Differential verification (wardlatch snapshot / diff). Each case is built to PRODUCE a specific verdict, then
// asserts the reasoning named it — a test that cannot distinguish a landed fix from a silent rebuild would be useless.
import './support/no-real-home.cjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { diffSnapshots, diffMain, buildSnapshot, loadIncidents } from '../lib/diffcli.mjs';

const snap = (over = {}) => ({
  wardlatch_snapshot: 1, version: '1.1.0', capturedAt: '2026-12-20T00:00:00.000Z',
  os: { platform: 'darwin', product: '27.3', build: '26C62' }, parity: [], binaries: [], ...over,
});
const gitBin = (sha, ver = '2.54.0') => ({ key: 'git (Command Line Tools)', path: '/Library/Developer/CommandLineTools/usr/bin/git', exists: true, sha256: sha, version: ver });
const parity = (status, cve = 'CVE-2026-113408', program = 'git') => ({ incident: 'git-2026-11', cve, program, status, severity: 'high', title: 't' });

test('FIX LANDED: a byte-marker verdict goes EXPOSED -> SAFE', () => {
  const { findings } = diffSnapshots(snap({ parity: [parity('EXPOSED')] }), snap({ parity: [parity('SAFE')] }));
  assert.ok(findings.some((f) => f.verdict === 'FIX LANDED' && f.cve === 'CVE-2026-113408'));
});

test('REGRESSION: a verdict goes SAFE -> EXPOSED', () => {
  const { findings } = diffSnapshots(snap({ parity: [parity('SAFE')] }), snap({ parity: [parity('EXPOSED')] }));
  assert.ok(findings.some((f) => f.verdict === 'REGRESSION — the fix is gone'));
});

test('SILENT REBUILD: new bytes, SAME version, no exposed marker -> flagged, not called a fix', () => {
  const { findings } = diffSnapshots(snap({ binaries: [gitBin('aaaa1111')] }), snap({ binaries: [gitBin('bbbb2222')] }));
  const f = findings.find((x) => x.path && x.path.includes('CommandLineTools'));
  assert.equal(f.verdict, 'SILENT REBUILD');
});

test('INCOMPLETE PATCH: new bytes, same version, AND a marker still EXPOSED after', () => {
  const b = snap({ binaries: [gitBin('aaaa1111')], parity: [parity('EXPOSED')] });
  const a = snap({ binaries: [gitBin('bbbb2222')], parity: [parity('EXPOSED')] });
  assert.ok(diffSnapshots(b, a).findings.some((f) => f.verdict === 'INCOMPLETE PATCH'));
});

test('UPDATED (version bump): new bytes AND new version is not flagged as silent/incomplete', () => {
  const { findings, lines } = diffSnapshots(snap({ binaries: [gitBin('aaaa1111', '2.54.0')] }), snap({ binaries: [gitBin('bbbb2222', '2.56.1')] }));
  assert.equal(findings.filter((f) => f.verdict === 'SILENT REBUILD' || f.verdict === 'INCOMPLETE PATCH').length, 0);
  assert.ok(lines.join('\n').includes('updated: version 2.54.0 -> 2.56.1'));
});

test('UNCHANGED: identical snapshots with nothing exposed produce no findings', () => {
  const s = snap({ binaries: [gitBin('aaaa1111')], parity: [parity('SAFE')] });
  assert.equal(diffSnapshots(s, JSON.parse(JSON.stringify(s))).findings.length, 0);
});

test('diffMain rejects non-snapshot JSON', () => {
  const errs = []; const code = diffMain(['diff', '/dev/null', '/dev/null'], { err: (s) => errs.push(s), out: () => {} });
  assert.equal(code, 2); // /dev/null parses empty -> not a snapshot (or not-found); either way exit 2
});

test('diffMain snapshot PRINTS a schema-1 JSON to stdout (writes nothing)', () => {
  const out = [];
  const code = diffMain(['snapshot'], { out: (s) => out.push(s), err: () => {}, now: new Date('2026-12-21T00:00:00Z'), version: '1.1.0' });
  assert.equal(code, 0);
  const s = JSON.parse(out.join('\n'));
  assert.equal(s.wardlatch_snapshot, 1);
  assert.equal(s.version, '1.1.0');
  assert.ok(Array.isArray(s.binaries) && Array.isArray(s.parity));
});

test('buildSnapshot is deterministic in its captured time and runs off-darwin', () => {
  const s = buildSnapshot({ now: new Date('2026-01-02T03:04:05Z'), version: '9.9.9', os: 'linux' });
  assert.equal(s.capturedAt, '2026-01-02T03:04:05.000Z');
  assert.equal(s.version, '9.9.9');
  assert.equal(s.os.platform, 'linux');
});

const verdicts = (b, a) => diffSnapshots(snap(b), snap(a));
test('STILL EXPOSED: exposed before and after is said, never "no change"', () => {
  const r = verdicts({ parity: [parity('EXPOSED')] }, { parity: [parity('EXPOSED')] });
  assert.deepEqual(r.findings.map((f) => f.verdict), ['STILL EXPOSED']);
  assert.match(r.lines.join('\n'), /EXPOSED -> EXPOSED {3}\*\* STILL EXPOSED \*\*/);
});

test('COULD NOT BE COMPARED: a missing hash on either side is never "unchanged"', () => {
  for (const [b, a] of [[null, 'aaaa'], ['aaaa', null], [null, null]]) {
    const r = verdicts({ binaries: [gitBin(b)] }, { binaries: [gitBin(a)] });
    assert.deepEqual(r.findings.map((f) => f.verdict), ['COULD NOT BE COMPARED'], `${b} -> ${a}`);
    assert.doesNotMatch(r.lines.join('\n'), /unchanged/);
  }
});

test('VERSION CHANGED, SAME BYTES: a launcher whose library moved is not "unchanged"', () => {
  const r = verdicts({ binaries: [gitBin('aaaa', '8.14.1')] }, { binaries: [gitBin('aaaa', '8.99.0')] });
  assert.deepEqual(r.findings.map((f) => f.verdict), ['VERSION CHANGED, SAME BYTES']);
  assert.doesNotMatch(r.lines.join('\n'), /unchanged/);
});

test('a snapshot from someone else cannot send control characters to the terminal', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wl-diff-')), evil = '\u001b[2J\u001b]0;x\u0007\u202e';
  try {
    const f = join(dir, 's.json');
    const bin = { ...gitBin('aaaa', `1.2.3${evil}`), path: `/x${evil}` };
    writeFileSync(f, JSON.stringify(snap({ capturedAt: evil, os: { product: evil, build: evil }, binaries: [bin], parity: [parity('EXPOSED', evil)] })));
    const seen = []; const io = { out: (s) => seen.push(s), err: (s) => seen.push(s) };
    assert.equal(diffMain(['diff', f, f], io), 0); diffMain(['diff', f, f, '--json'], io); diffMain(['diff', `/none${evil}`, f], io);
    assert.ok(seen.length > 5); assert.doesNotMatch(seen.join('\n'), /[\u0000-\u0009\u000b-\u001f\u007f\u202a-\u202e]/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('every program docs/DIFF.md says has a verdict gets a row from a real snapshot', () => {
  const with_ = loadIncidents().filter((i) => i.program && Array.isArray(i.markers)).map((i) => i.id);
  assert.deepEqual(with_, ['apple-curl-2026-12'], 'a new byte-marker incident: update docs/DIFF.md and lib/diffcli.mjs, which name only curl');
});
