// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// teamviewer-2026-12: TeamViewer's TV-2026-1017 (7 Dec 2026), CVE-2026-125690, CVSS 10.0. Fixed in 15.84.7, and on older
// lines in 15.64.12, 14.7.48883 and 13.2.154024 (macOS) / 13.2.154025 (Linux). No affected range is named.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkVersionFiles } from '../lib/installs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'teamviewer-2026-12.json'), 'utf8'));
const V = INC.versionFiles;
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-tv-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const plist = (v) => `<?xml version="1.0"?>\n<plist version="1.0">\n<dict>\n\t<key>CFBundleShortVersionString</key>\n\t<string>${v}</string>\n</dict>\n</plist>\n`;
const rows = (files) => { const root = join(dir, `r-${Math.random()}`); for (const [p, t] of Object.entries(files)) { const f = join(root, p); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, t); } return checkVersionFiles(V, { root }); };
const mac = (v, app = 'TeamViewer.app') => { const r = rows({ [`Applications/${app}/Contents/Info.plist`]: plist(v) }); assert.equal(r.length, 1, JSON.stringify(r)); return r[0]; };

test('TV1 the Mac app: below its line\'s fix EXPOSED, at or past it SAFE, a line with no fix EXPOSED', () => {
  for (const [v, want] of [['15.84.6', 'EXPOSED'], ['15.84.7', 'SAFE'], ['15.85.1', 'SAFE'], ['15.70.3', 'EXPOSED'], ['15.64.11', 'EXPOSED'], ['15.64.12', 'SAFE'],
    ['14.7.48882', 'EXPOSED'], ['14.7.48883', 'SAFE'], ['13.2.154023', 'EXPOSED'], ['13.2.154024', 'SAFE'], ['12.0.1', 'EXPOSED']]) {
    assert.equal(mac(v).status, want, v);
  }
  assert.match(mac('12.0.1').reason, /no fix for the 12\.0 line/);
});

test('TV2 Host and QuickSupport are read and named; Linux uses its own 13.2 build', () => {
  const h = mac('15.80.0', 'TeamViewerHost.app');
  assert.deepEqual([h.status, h.product], ['EXPOSED', 'TeamViewer Host']);
  assert.equal(mac('15.84.7', 'TeamViewerQS.app').product, 'TeamViewer QuickSupport');
  const dpkg = (pkg, v) => rows({ 'var/lib/dpkg/status': `Package: ${pkg}\nStatus: install ok installed\nVersion: ${v}\n\n` });
  assert.deepEqual(dpkg('teamviewer', '13.2.154024').map((r) => r.status), ['EXPOSED'], 'the macOS build number is below Linux\'s fix');
  assert.deepEqual(dpkg('teamviewer', '13.2.154025').map((r) => r.status), ['SAFE']);
  assert.deepEqual(dpkg('teamviewer-host', '15.84.6').map((r) => r.status), ['EXPOSED'], 'the Host package, from the same dpkg file');
  assert.deepEqual(rows({ 'var/lib/dpkg/status': 'Package: other\nStatus: install ok installed\nVersion: 1\n\n' }), []);
});
