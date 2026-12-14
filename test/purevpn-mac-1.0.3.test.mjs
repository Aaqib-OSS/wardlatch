// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// PureVPN for Mac, CVE-2026-150717 (purevpn-mac-2026-12). The CVE record (VulDB, 13 Dec 2026) names PureVPN for macOS
// "up to 7.2.1" and says the vendor did not respond: there is no fixed version. So 7.2.1 and older are EXPOSED, a newer
// version is UNKNOWN (no source says it has a fix, and none says it hasn't), and the root helper the app installs, which
// stays after the app is deleted and carries no version this check reads, is UNKNOWN wherever it is found. No PureVPN
// was installed on the Mac this was written on: the Info.plist here is written to Apple's format, not copied from a real
// bundle, and the helper here is a stand-in file (its presence is the answer; nothing is read from it).
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, chmodSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkVersionFiles } from '../lib/installs.mjs';
import { judgeVersion } from '../lib/binaries.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'purevpn-mac-2026-12.json'), 'utf8'));
const HELPER = '/Library/PrivilegedHelperTools/com.purevpn.macapp.HelperTool';
// the system-wide places only: the ~/Applications one is read through HOME, in the command's test below
const RULE = { ...INC.versionFiles, files: INC.versionFiles.files.filter((f) => !f.path.startsWith('~')) };
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-purevpn-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const fresh = (name) => { const d = join(dir, name); mkdirSync(d, { recursive: true }); return d; };
// the build (9H7.0.2, the researcher's) beside the version, so the pattern has to find the right key
const plist = (v) => `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n\t<key>CFBundleIdentifier</key>\n\t<string>com.purevpn.macapp.App</string>\n\t<key>CFBundleShortVersionString</key>\n\t<string>${v}</string>\n\t<key>CFBundleVersion</key>\n\t<string>9H7.0.2</string>\n</dict>\n</plist>\n`;
const app = (root, text) => { const f = join(root, 'Applications', 'PureVPN.app', 'Contents', 'Info.plist'); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, text); return f; };
const helper = (root) => { const f = join(root, HELPER); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, Buffer.from([0xcf, 0xfa, 0xed, 0xfe])); return f; };
const judge = (root) => checkVersionFiles(RULE, { root });
const cli = (home, args = []) => {
  const { NODE_OPTIONS, ...rest } = process.env;
  return spawnSync(process.execPath, ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs'), BIN, '--incident', 'purevpn-mac-2026-12', ...args], { encoding: 'utf8', env: { ...rest, HOME: home, PATH: fresh(`p-${Math.random()}`), WARDLATCH_TEST_OWN_DIR: dir } });
};

test('P1 the facts are the CVE record\'s: up to 7.2.1, local, no fix, the vendor silent, not in CISA\'s catalog, and no word of an attack', () => {
  const v = INC.versionFiles;
  assert.equal(INC.advisory, 'https://www.cve.org/CVERecord?id=CVE-2026-150717');
  assert.deepEqual(v.bad, { from: '0', to: '7.2.1' });
  assert.equal(v.minVersion, undefined); assert.equal(v.fixedIn, undefined);
  assert.equal(INC.fixPublished.date, null);
  assert.match(INC.summary, /up to 7\.2\.1/); assert.match(INC.summary, /the attack is local/);
  assert.match(INC.summary, /the vendor was contacted early about this disclosure but did not respond in any way/);
  assert.match(v.fix, /^PureVPN has published no fix\./);
  // CISA does not list it (catalog 2026.12.11; test/kev.test.mjs holds that to the snapshot)
  assert.equal(INC.kev, undefined);
  assert.doesNotMatch(JSON.stringify(INC), /in the wild|actively exploited|is exploited|being exploited/i);
  // the helper's path is the researcher's, and it is the one file whose presence is the answer
  assert.deepEqual(v.files.filter((f) => f.whenFound).map((f) => [f.path, f.whenFound.status]), [[HELPER, 'UNKNOWN']]);
});

test('P2 the Mac app: up to 7.2.1 is EXPOSED, newer is UNKNOWN (no fix is known, so never SAFE), and the reasons say so', () => {
  for (const [v, want] of [['7.2.1', 'EXPOSED'], ['7.2.0', 'EXPOSED'], ['7.0.3', 'EXPOSED'], ['6.9.0', 'EXPOSED'], ['1.0', 'EXPOSED'],
    ['7.2.2', 'UNKNOWN'], ['7.3.0', 'UNKNOWN'], ['8.0.0', 'UNKNOWN'], ['7.2.1.1', 'UNKNOWN']]) {
    const root = fresh(`mac-${v}`); app(root, plist(v));
    const rows = judge(root);
    assert.equal(rows.length, 1, `${v}: ${JSON.stringify(rows)}`);
    assert.equal(rows[0].status, want, `${v}: ${JSON.stringify(rows[0])}`); assert.equal(rows[0].version, v);
  }
  const reason = (v) => { const root = fresh(`why-${v}`); app(root, plist(v)); return judge(root)[0].reason; };
  assert.equal(reason('7.2.1'), 'version 7.2.1 is in the affected range 0 to 7.2.1');
  assert.equal(reason('7.3.0'), INC.versionFiles.pendingNote);
  // the control: without pendingUntil a version past the range has nothing to be judged against, and says so; it is
  // never SAFE either way, because no source names a fixed version
  const { pendingUntil, pendingNote, ...without } = INC.versionFiles;
  assert.match(judgeVersion('7.3.0', without).reason, /says nothing to compare it against/);
  for (const v of ['7.2.2', '9.9.9']) assert.notEqual(judgeVersion(v, INC.versionFiles).status, 'SAFE', v);
});

test('P3 the root helper: found is UNKNOWN with its own reason, with or without the app, and the app\'s row is unchanged beside it', () => {
  const alone = fresh('helper-alone'); helper(alone);
  assert.deepEqual(judge(alone).map((r) => [r.status, r.label, r.reason]), [['UNKNOWN', 'root helper', INC.versionFiles.files[2].whenFound.reason]]);
  assert.match(judge(alone)[0].reason, /it stays after the PureVPN app is deleted/);
  const both = fresh('helper-both'); helper(both); app(both, plist('7.2.1'));
  assert.deepEqual(judge(both).map((r) => [r.status, r.label]), [['EXPOSED', 'Mac app'], ['UNKNOWN', 'root helper']]);
  // the control: no helper, no app, nothing reported
  assert.deepEqual(judge(fresh('helper-none')), []);
});

test('P4 a version that cannot be read is UNKNOWN, never SAFE and never left out: no key, the build in its place, a locked file', () => {
  const ok = fresh('read-ok'); app(ok, plist('7.2.1'));
  assert.equal(judge(ok)[0].status, 'EXPOSED', 'the control: the same bundle with a readable version is judged');
  const nokey = fresh('read-nokey'); app(nokey, plist('7.2.1').replace('CFBundleShortVersionString', 'CFBundleOther'));
  assert.deepEqual(judge(nokey).map((r) => [r.status, r.reason]), [['UNKNOWN', 'found, but no version could be read from it']]);
  // CFBundleVersion (the build) is not the version: it must not be read in its place
  const build = fresh('read-build'); app(build, plist('7.2.1').replace('<key>CFBundleShortVersionString</key>\n\t<string>7.2.1</string>\n', ''));
  assert.equal(judge(build)[0].status, 'UNKNOWN');
  const locked = fresh('read-locked'); chmodSync(app(locked, plist('7.2.1')), 0);
  assert.deepEqual(judge(locked).map((r) => r.status), ['UNKNOWN']);
});

test('P5 the command: an app in ~/Applications up to 7.2.1 is exit 1 with the no-fix advice; a newer one exit 2; none at all a receipted SAFE', () => {
  const home = fresh('cli-exposed'); app(home, plist('7.2.1'));
  const t = cli(home);
  assert.equal(t.status, 1, t.stdout + t.stderr);
  assert.match(t.stdout, /^EXPOSED +PureVPN \(Mac app\) 7\.2\.1 +~\/Applications\/PureVPN\.app\/Contents\/Info\.plist$/m);
  assert.match(t.stdout, /fix: PureVPN has published no fix\./);
  assert.match(t.stdout, /deleting the app leaves \/Library\/PrivilegedHelperTools\/com\.purevpn\.macapp\.HelperTool behind/);
  assert.doesNotMatch(t.stdout, /CISA KEV/);
  const newer = fresh('cli-newer'); app(newer, plist('7.3.0'));
  const u = cli(newer, ['--json']);
  assert.equal(u.status, 2, u.stdout + u.stderr);
  assert.deepEqual(JSON.parse(u.stdout).results.map((x) => [x.status, x.version]), [['UNKNOWN', '7.3.0']]);
  const none = cli(fresh('cli-none'), ['--json']);
  assert.equal(none.status, 0, none.stdout + none.stderr);
  const rows = JSON.parse(none.stdout).results;
  assert.equal(rows.length, 1); assert.equal(rows[0].status, 'SAFE'); assert.ok(rows[0].searched.length, 'it names where it looked');
  assert.match(rows[0].reason, /^no PureVPN app and no PureVPN root helper found in the places this check reads/);
});
