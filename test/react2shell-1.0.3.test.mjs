// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// React2Shell, CVE-2025-55182 (react2shell-2025-12): React's advisory GHSA-fv66-9v8q-g76r names react-server-dom-webpack,
// -parcel and -turbopack 19.0.0, 19.1.0, 19.1.1 and 19.2.0 (fixed in 19.0.1, 19.1.2, 19.2.1); Next.js's advisory
// GHSA-9qr9-h5gf-34mp names next 15.x and 16.x (fixed in 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, 16.0.7). CISA
// lists it as exploited (added 5 Dec 2025) with known ransomware use. Before this file Wardlatch caught the
// react-server-dom-* versions only through react-rsc-2026-11 (a later flaw, wider ranges) and missed Next.js 15 and
// 16.0, which carry their own copy of the code.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'react2shell-2025-12.json'), 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-react2shell-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const fresh = (name) => { const d = join(dir, name); mkdirSync(d, { recursive: true }); return d; };
// an npm lockfile (version 3) that pins one package, beside react so the check has to pick the right one
const project = (name, pkg, v) => {
  const d = fresh(name);
  writeFileSync(join(d, 'package-lock.json'), JSON.stringify({ name: 'app', lockfileVersion: 3, requires: true, packages: { '': { name: 'app', dependencies: { [pkg]: v } }, 'node_modules/react': { version: '19.1.0' }, [`node_modules/${pkg}`]: { version: v } } }, null, 2));
  return d;
};
const cli = (args, incident = 'react2shell-2025-12') => {
  const { NODE_OPTIONS, ...rest } = process.env;
  return spawnSync(process.execPath, ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs'), BIN, '--incident', incident, ...args], { encoding: 'utf8', env: { ...rest, HOME: fresh(`h-${Math.random()}`), PATH: fresh(`p-${Math.random()}`), WARDLATCH_TEST_OWN_DIR: dir } });
};
const verdict = (pkg, v, incident) => {
  const r = cli(['--json', '--paths', project(`${incident ?? 'r2s'}-${pkg}-${v}`, pkg, v)], incident);
  const rows = JSON.parse(r.stdout).results.filter((x) => x.what?.startsWith(pkg) || x.status !== 'SAFE');
  return [rows.map((x) => x.status).join(',') || 'SAFE', r.status];
};

test('R1 the facts are the advisories\' and CISA\'s: the versions named, the fixes, the KEV row with ransomware use', () => {
  const by = Object.fromEntries(INC.lockfiles.packages.map((p) => [p.name, p.ranges.map((r) => `${r.introduced}-${r.fixed}`)]));
  for (const p of ['react-server-dom-webpack', 'react-server-dom-parcel', 'react-server-dom-turbopack']) assert.deepEqual(by[p], ['19.0.0-19.0.1', '19.1.0-19.1.2', '19.2.0-19.2.1'], p);
  assert.deepEqual(by.next, ['15.0.0-15.0.5', '15.1.0-15.1.9', '15.2.0-15.2.6', '15.3.0-15.3.6', '15.4.0-15.4.8', '15.5.0-15.5.7', '16.0.0-16.0.7']);
  assert.deepEqual(INC.kev, [{ cve: 'CVE-2025-55182', vendorProject: 'Meta', product: 'React Server Components', dateAdded: '2025-12-05', dueDate: '2025-12-12' }]);
  assert.match(INC.summary, /"There is an unauthenticated remote code execution vulnerability in React Server Components\."/);
  assert.match(INC.summary, /marks its use in ransomware campaigns as known \(catalog 2026\.12\.11\)/);
  assert.match(INC.notCovered, /14\.3 canaries/);
});

test('R2 every version the advisories name is EXPOSED (exit 1), and each line\'s fix is SAFE (exit 0)', () => {
  for (const p of ['react-server-dom-webpack', 'react-server-dom-parcel', 'react-server-dom-turbopack']) {
    for (const v of ['19.0.0', '19.1.0', '19.1.1', '19.2.0']) assert.deepEqual(verdict(p, v), ['EXPOSED', 1], `${p} ${v}`);
    for (const v of ['19.0.1', '19.1.2', '19.2.1', '18.3.1']) assert.deepEqual(verdict(p, v), ['SAFE', 0], `${p} ${v}`);
  }
  for (const v of ['15.0.0', '15.0.4', '15.1.8', '15.2.5', '15.3.0', '15.4.7', '15.5.6', '16.0.0', '16.0.6']) assert.deepEqual(verdict('next', v), ['EXPOSED', 1], `next ${v}`);
  for (const v of ['15.0.5', '15.1.9', '15.2.6', '15.3.6', '15.4.8', '15.5.7', '16.0.7', '14.2.30', '13.5.6']) assert.deepEqual(verdict('next', v), ['SAFE', 0], `next ${v}`);
});

test('R3 the gap this closes: before it, Next.js 15 read SAFE under the React incident Wardlatch already had; react-server-dom-* did not', () => {
  // the control that shows the instrument can differ: the older incident says SAFE for the same lockfile
  assert.deepEqual(verdict('next', '15.3.0', 'react-rsc-2026-11'), ['SAFE', 0]);
  assert.deepEqual(verdict('next', '15.3.0'), ['EXPOSED', 1]);
  assert.deepEqual(verdict('react-server-dom-webpack', '19.1.1', 'react-rsc-2026-11'), ['EXPOSED', 1]);
});

test('R4 the command\'s words: the KEV line, the advice for each package, the source', () => {
  const t = cli(['--paths', project('words', 'next', '15.5.6')]);
  assert.equal(t.status, 1, t.stdout + t.stderr);
  assert.match(t.stdout, /CISA KEV: Meta React Server Components CVE-2025-55182 is known to be exploited/);
  assert.match(t.stdout, /fix: Update next to the fixed release of its line \(15\.0\.5, 15\.1\.9, 15\.2\.6, 15\.3\.6, 15\.4\.8, 15\.5\.7 or 16\.0\.7\) or later/);
  assert.match(t.stdout, /^Source: https:\/\/github\.com\/facebook\/react\/security\/advisories\/GHSA-fv66-9v8q-g76r$/m);
});
