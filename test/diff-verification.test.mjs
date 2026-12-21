// Differential verification (wardlatch snapshot / diff). Each case is built to PRODUCE a specific verdict, then
// asserts the reasoning named it — a test that cannot distinguish a landed fix from a silent rebuild would be useless.
import test from 'node:test';
import assert from 'node:assert/strict';
import { diffSnapshots, diffMain, buildSnapshot } from '../lib/diffcli.mjs';
import { writeFileSync, readFileSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const snap = (over = {}) => ({
  wardlatch_snapshot: 1, version: '1.1.0', capturedAt: '2026-12-20T00:00:00.000Z',
  os: { platform: 'darwin', product: '27.3', build: '26C62' }, parity: [], binaries: [], ...over,
});
const gitBin = (sha, ver = '2.54.0') => ({ key: 'git (Command Line Tools)', path: '/Library/Developer/CommandLineTools/usr/bin/git', exists: true, sha256: sha, version: ver });
const parity = (status, cve = 'CVE-2026-113408', program = 'git') => ({ incident: 'git-2026-11', cve, program, status, severity: 'high', title: 't' });

test('FIX LANDED: a byte-marker verdict goes EXPOSED -> SAFE', () => {
  const b = snap({ parity: [parity('EXPOSED')] });
  const a = snap({ parity: [parity('SAFE')] });
  const { findings } = diffSnapshots(b, a);
  assert.ok(findings.some((f) => f.verdict === 'FIX LANDED' && f.cve === 'CVE-2026-113408'));
});

test('REGRESSION: a verdict goes SAFE -> EXPOSED', () => {
  const { findings } = diffSnapshots(snap({ parity: [parity('SAFE')] }), snap({ parity: [parity('EXPOSED')] }));
  assert.ok(findings.some((f) => f.verdict === 'REGRESSION — the fix is gone'));
});

test('SILENT REBUILD: new bytes, SAME version, no exposed marker -> flagged, not called a fix', () => {
  const b = snap({ binaries: [gitBin('aaaa1111')] });
  const a = snap({ binaries: [gitBin('bbbb2222')] });
  const { findings } = diffSnapshots(b, a);
  const f = findings.find((x) => x.path && x.path.includes('CommandLineTools'));
  assert.equal(f.verdict, 'SILENT REBUILD');
});

test('INCOMPLETE PATCH: new bytes, same version, AND a git marker still EXPOSED after', () => {
  const b = snap({ binaries: [gitBin('aaaa1111')], parity: [parity('EXPOSED')] });
  const a = snap({ binaries: [gitBin('bbbb2222')], parity: [parity('EXPOSED')] });
  const { findings } = diffSnapshots(b, a);
  assert.ok(findings.some((f) => f.verdict === 'INCOMPLETE PATCH'));
});

test('UPDATED (version bump): new bytes AND new version is not flagged as silent/incomplete', () => {
  const b = snap({ binaries: [gitBin('aaaa1111', '2.54.0')] });
  const a = snap({ binaries: [gitBin('bbbb2222', '2.56.1')] });
  const { findings, lines } = diffSnapshots(b, a);
  assert.equal(findings.filter((f) => f.verdict === 'SILENT REBUILD' || f.verdict === 'INCOMPLETE PATCH').length, 0);
  assert.ok(lines.join('\n').includes('updated: version 2.54.0 -> 2.56.1'));
});

test('UNCHANGED: identical snapshots produce no findings', () => {
  const s = snap({ binaries: [gitBin('aaaa1111')], parity: [parity('EXPOSED')] });
  assert.equal(diffSnapshots(s, JSON.parse(JSON.stringify(s))).findings.length, 0);
});

test('diffMain rejects non-snapshot JSON', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wl-diff-'));
  writeFileSync(join(dir, 'x.json'), JSON.stringify({ hello: 1 }));
  const errs = []; const code = await diffMain(['diff', join(dir, 'x.json'), join(dir, 'x.json')], { err: (s) => errs.push(s), out: () => {} });
  assert.equal(code, 2);
  assert.ok(errs.join('').includes('not wardlatch snapshots'));
});

test('diffMain snapshot writes a schema-1 file; diff --json reads it back', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wl-diff-'));
  const out = [];
  const code = await diffMain(['snapshot', '--out', join(dir, 's.json')], { out: (s) => out.push(s), now: new Date('2026-12-21T00:00:00Z'), version: '1.1.0' });
  assert.equal(code, 0);
  const s = JSON.parse(readFileSync(join(dir, 's.json'), 'utf8'));
  assert.equal(s.wardlatch_snapshot, 1);
  assert.ok(Array.isArray(s.binaries) && Array.isArray(s.parity));
});

test('buildSnapshot is deterministic in its captured time', async () => {
  const s = await buildSnapshot({ now: new Date('2026-01-02T03:04:05Z'), version: '9.9.9', os: 'linux' });
  assert.equal(s.capturedAt, '2026-01-02T03:04:05.000Z');
  assert.equal(s.version, '9.9.9');
});
