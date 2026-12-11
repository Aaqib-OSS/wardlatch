// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// solarwinds-whd-2026-12: SolarWinds Web Help Desk, CVE-2025-26399 (CVSS 9.8, CISA KEV 9 Mar 2026, ransomware use known).
// Affected 12.8.7 and all previous versions; fixed in 12.8.7 Hotfix 1. The hotfix replaces jar files and no documented
// file records it, so 12.8.7 is REVIEW, never SAFE; a 12.x install folder with no documented version file is UNKNOWN.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkVersionFiles } from '../lib/installs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'solarwinds-whd-2026-12.json'), 'utf8'));
const V = INC.versionFiles;
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-whd-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const tree = (files, dirs = []) => {
  const root = join(dir, `r-${Math.random()}`);
  mkdirSync(root, { recursive: true });
  for (const d of dirs) mkdirSync(join(root, d), { recursive: true });
  for (const [p, t] of Object.entries(files)) { const f = join(root, p); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, t); }
  return root;
};
const rows = (files, dirs) => checkVersionFiles(V, { root: tree(files, dirs) });
const one = (v) => { const r = rows({ 'opt/webhelpdesk/VERSION': v }); assert.equal(r.length, 1, JSON.stringify(r)); return r[0]; };

test('WHD1 exposed: below 12.8.7 is EXPOSED, and the reason names the vendor\'s fix, Hotfix 1', () => {
  for (const v of ['12.8.6', '12.8.6.1234\n', '12.7.13', '12.4']) assert.equal(one(v).status, 'EXPOSED', v);
  assert.match(one('12.8.6').reason, /fixed in 12\.8\.7 Hotfix 1/);
});

test('WHD2 fixed: past 12.8.7 (12.8.8, the 2026 releases) is SAFE, with the version file in its receipt', () => {
  for (const v of ['12.8.8', '12.8.8.2001', '2026.4', '2026.2.1\n']) {
    const r = one(v);
    assert.equal(r.status, 'SAFE', v);
    assert.ok(r.searched.some((s) => String(s).endsWith('/opt/webhelpdesk/VERSION')), JSON.stringify(r.searched));
  }
});

test('WHD3 the hotfix cannot be read from disk: 12.8.7, with or without a build number, is REVIEW, never SAFE', () => {
  for (const v of ['12.8.7', '12.8.7\n', '12.8.7.1813', ' v12.8.7', '12.8.7-rc1']) {
    const r = one(v);
    assert.equal(r.status, 'REVIEW', v);
    assert.match(r.reason, /Hotfix 1/);
  }
  // the control: 12.8.70 is not 12.8.7
  assert.equal(one('12.8.70').status, 'SAFE');
});

test('WHD4 a 12.x install folder (Linux, macOS), whose guide names no version file, is UNKNOWN; so is /opt/webhelpdesk with no VERSION', () => {
  for (const d of ['usr/local/webhelpdesk', 'Library/WebHelpDesk', 'opt/webhelpdesk']) {
    const r = rows({}, [d]);
    assert.deepEqual(r.map((x) => x.status), ['UNKNOWN'], d);
  }
  // a VERSION file that names no version is UNKNOWN (the file and its folder), not SAFE, and the folder adds no second
  // row once a version is read
  assert.deepEqual(rows({ 'opt/webhelpdesk/VERSION': 'unknown\n' }).map((x) => x.status), ['UNKNOWN', 'UNKNOWN']);
  assert.equal(rows({ 'opt/webhelpdesk/VERSION': '12.8.8\n' }).length, 1);
});

test('WHD5 not installed: nothing is reported, and the walk names where it got to', () => {
  const reached = [];
  const root = tree({ 'opt/other/VERSION': '12.8.6' }, ['usr/local/other']);
  assert.deepEqual(checkVersionFiles(V, { root, reached }), []);
  assert.ok(reached.length, 'the receipt has somewhere it looked');
});

test('WHD6 the incident cites its sources and carries CISA\'s row', () => {
  assert.equal(INC.kev[0].cve, 'CVE-2025-26399');
  assert.equal(INC.kev[0].dateAdded, '2026-03-09');
  assert.ok(INC.sources.some((s) => s.startsWith('https://nvd.nist.gov/')) && INC.advisory.startsWith('https://www.solarwinds.com/'));
});
