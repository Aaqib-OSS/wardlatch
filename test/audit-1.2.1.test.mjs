// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
//
// The 22 Dec 2026 audit: a Windows-only flaw read as EXPOSED on Macs and Linux, and two Python forms that read SAFE with
// a vulnerable pin inside.
import './support/no-real-home.cjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { judgePinned, pinnedIn } from '../lib/lockfiles.mjs';

const inc = JSON.parse(readFileSync(new URL('../lib/incidents/ghsa-critical.json', import.meta.url), 'utf8'));
const rule = (n) => { let r; JSON.stringify(inc, (k, v) => { if (v?.name === n && v.ranges) r = v; return v; }); assert.ok(r, n); return r; };
const on = (n, v, os) => judgePinned(v, rule(n), undefined, '', os);

test('AU1 the four Windows-only advisories are marked, and nothing else is', () => {
  const marked = new Set(); JSON.stringify(inc, (k, v) => { if (v?.platforms) marked.add(v.source.match(/GHSA-[\w-]+/)[0]); return v; });
  assert.deepEqual([...marked].sort(), ['GHSA-6f6j-wx9w-ff4j', 'GHSA-ghv9-86vm-4v8m', 'GHSA-p293-qw3h-jr36', 'GHSA-w4hw-qcx7-56pr']);
});

test('AU2 cross-spawn 7.0.6: EXPOSED on Windows, REVIEW naming Windows elsewhere, SAFE once fixed', () => {
  assert.equal(on('cross-spawn', '7.0.6', 'win32').status, 'EXPOSED');
  for (const os of ['darwin', 'linux']) {
    const r = on('cross-spawn', '7.0.6', os);
    assert.equal(r.status, 'REVIEW'); assert.match(r.reason, /affects Windows only .*not this machine/);
    assert.equal(on('cross-spawn', '7.1.0', os).status, 'SAFE');
  }
});

test('AU3 a range that applies everywhere still wins over a Windows-only one, in either order', () => {
  const win = { introduced: '1.0.0', fixed: '2.0.0', platforms: ['win32'] }, all = { introduced: '1.0.0', fixed: '1.5.0' };
  for (const ranges of [[win, all], [all, win]]) {
    const r = { name: 'x', source: 's', ranges };
    assert.equal(judgePinned('1.2.0', r, undefined, '', 'linux').status, 'EXPOSED');
    assert.equal(judgePinned('1.7.0', r, undefined, '', 'linux').status, 'REVIEW');
  }
  assert.equal(on('next', '15.0.0', 'darwin').status, 'EXPOSED');
});

test('AU4 requirements: -rbase.txt, -cbase.txt and -egit+… are read as pip reads them', () => {
  for (const l of ['-r../base.txt', '-rdeps/base.txt', '-cother.cfg', '-r=../base.txt']) assert.ok(pinnedIn('requirements', `${l}\n`, ['starlette']).error, l);
  const e = pinnedIn('requirements', '-egit+https://example.com/s.git#egg=starlette\n', ['starlette']);
  assert.deepEqual(e.pins.map((p) => [p.name, p.version]), [['starlette', '']]);
  assert.ok(pinnedIn('requirements', '-e.\n', ['starlette']).error);
});

test('AU5 Pipfile.lock: a custom group is read, and one that is not a map is an error', () => {
  const lock = (o) => JSON.stringify({ _meta: {}, default: {}, develop: {}, ...o });
  assert.deepEqual(pinnedIn('pipfile', lock({ prod: { starlette: { version: '==0.46.0' } } }), ['starlette']).pins, [{ name: 'starlette', version: '0.46.0' }]);
  assert.ok(pinnedIn('pipfile', lock({ prod: 'x' }), ['starlette']).error);
});
