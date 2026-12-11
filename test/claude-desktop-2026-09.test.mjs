// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// claude-desktop-2026-09: Anthropic's GHSA-v234-4jrq-mgg6 (25 Sep 2026), Claude Desktop on macOS from 1.1.3918 up to but
// not including 1.15962.0, fixed in 1.15962.0. Anthropic's changelog lists 1.15962.0 (25 Jun 2026) before every 2.x to
// 7.x release and before 18.19841.1 (1 Dec 2026), "the first number moves to 18", so 18.x compares as later.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkVersionFiles } from '../lib/installs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'claude-desktop-2026-09.json'), 'utf8'));
const V = INC.versionFiles;
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-cd-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const plist = (v) => `<?xml version="1.0"?>\n<plist version="1.0">\n<dict>\n\t<key>CFBundleIdentifier</key>\n\t<string>com.anthropic.claudefordesktop</string>\n\t<key>CFBundleShortVersionString</key>\n\t<string>${v}</string>\n</dict>\n</plist>\n`;
const rows = (files) => { const root = join(dir, `r-${Math.random()}`); mkdirSync(root, { recursive: true }); for (const [p, t] of Object.entries(files)) { const f = join(root, p); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, t); } return checkVersionFiles(V, { root }); };
const mac = (v) => { const r = rows({ 'Applications/Claude.app/Contents/Info.plist': plist(v) }); assert.equal(r.length, 1, JSON.stringify(r)); return r[0]; };

test('CD1 exposed: from 1.1.3918 up to but not including 1.15962.0, including the releases with the Dirty Frag VM kernel', () => {
  for (const v of ['1.1.3918', '1.11187.4', '1.11847.5', '1.15200.0', '1.15961.9']) assert.equal(mac(v).status, 'EXPOSED', v);
  assert.match(mac('1.15200.0').reason, /fixed in 1\.15962\.0/);
});

test('CD2 fixed: 1.15962.0 and every later release, the 18.x numbering included (this Mac\'s 18.35363.2), is SAFE', () => {
  for (const v of ['1.15962.0', '1.15962.2', '1.52386.6', '2.110.0', '7.37095.0', '18.19841.1', '18.35363.2', '19.9903.0']) {
    const r = mac(v);
    assert.equal(r.status, 'SAFE', v);
    assert.ok(r.searched.some((s) => String(s).endsWith('/Applications/Claude.app/Contents/Info.plist')), JSON.stringify(r.searched));
  }
});

test('CD3 below the affected range (the advisory starts at 1.1.3918) is SAFE with that reason; an unreadable version is UNKNOWN', () => {
  const r = mac('1.1.3917');
  assert.equal(r.status, 'SAFE');
  assert.match(r.reason, /older than the affected range/);
  assert.deepEqual(rows({ 'Applications/Claude.app/Contents/Info.plist': '<plist><dict></dict></plist>\n' }).map((x) => x.status), ['UNKNOWN']);
});

test('CD4 not installed: nothing is reported; a Claude.app in ~/Applications is read too', () => {
  assert.deepEqual(rows({ 'Applications/Other.app/Contents/Info.plist': plist('1.2.3') }), []);
  assert.ok(V.files.some((f) => f.path === '~/Applications/Claude.app/Contents/Info.plist'));
});

test('CD5 the incident names the advisory and the kernel CVE it chains with, and no KEV row (neither is in CISA\'s catalog)', () => {
  assert.match(INC.advisory, /GHSA-v234-4jrq-mgg6$/);
  assert.match(INC.summary, /CVE-2026-43284/);
  assert.equal(INC.kev, undefined);
  assert.match(INC.notCovered, /macOS only/);
});
