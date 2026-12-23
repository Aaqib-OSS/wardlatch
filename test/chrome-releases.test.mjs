// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Coverage phase 3c (vendor bulletins, 9 Dec 2026): Google's Chrome Releases blog, read whole (chrome-releases), and the
// generated chrome-releases incident, which judges an installed Chrome against every flaw Google rated critical or
// exploited in the window, per release line (lib/binaries.mjs judgeFixTable).
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parsePost, itemsOf, readChrome, PAGE, text } from '../scripts/coverage/chrome.mjs';
import { build } from '../scripts/coverage/chrome-incident.mjs';
import { check, namedCves } from '../scripts/coverage/check.mjs';
import { checkVersionFiles } from '../lib/installs.mjs';
import { judgeVersion } from '../lib/binaries.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'chrome-releases.json'), 'utf8'));
const SNAP = JSON.parse(readFileSync(join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json'), 'utf8'));
const DECLINED = JSON.parse(readFileSync(join(ROOT, 'scripts', 'coverage', 'declined.json'), 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-chromerel-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const fresh = (name) => { const d = join(dir, name); mkdirSync(d, { recursive: true }); return d; };
const post = (title, date, body) => ({ title: { $t: title }, published: { $t: `${date}T10:00:00.000-08:00` }, link: [{ rel: 'alternate', href: `https://example.test/${date}` }], content: { $t: body } });
const plist = (v) => `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n\t<key>CFBundleShortVersionString</key>\n\t<string>${v}</string>\n</dict>\n</plist>\n`;
const chromeAt = (v) => { const root = fresh(`c-${v}-${Math.random()}`); const f = join(root, 'Applications', 'Google Chrome.app', 'Contents', 'Info.plist'); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, plist(v)); return root; };
const V = INC.versionFiles;
const sys = { ...V, files: V.files.filter((f) => f.path.startsWith('/Applications/')) };
const one = (v, rule = sys) => { const rows = checkVersionFiles(rule, { root: chromeAt(v) }); assert.equal(rows.length, 1, JSON.stringify(rows)); return rows[0]; };

test('CR1 a desktop post: every CVE placed by its severity row or an in-the-wild sentence, one release line, the Mac build variants', () => {
  const p = parsePost(post('Stable Channel Update for Desktop', '2026-12-08', '<p>Chrome 159.0.8154.58 (Linux) 159.0.8154.58/.59 Windows/Mac</p>[$10,000][ 1 ] Critical CVE-2026-1001: Buffer overflow in ANGLE. [N/A][ 2 ] High CVE-2026-1002: UAF. Google is aware that an exploit for CVE-2026-1002 exists in the wild.'));
  assert.deepEqual([p.channel, p.date, p.line, p.builds], ['Stable Channel', '2026-12-08', '159', ['159.0.8154.58', '159.0.8154.59']]);
  assert.deepEqual(p.flaws, [{ cve: 'CVE-2026-1001', severity: 'Critical', itw: false }, { cve: 'CVE-2026-1002', severity: 'High', itw: true }]);
  // a CVE the parser can't place stops the read: it would otherwise leave scope unseen
  assert.throws(() => parsePost(post('Stable Channel Update for Desktop', '2026-12-08', 'Chrome 159.0.8154.58 fixes CVE-2026-1003 too. Critical CVE-2026-1001: x')), /CVE-2026-1003/);
  // two release lines in one post: which line a fix is on is not known
  assert.throws(() => parsePost(post('Extended Stable Update for Desktop', '2026-12-08', 'Chrome 156.0.8078.149 and 159.0.8154.58. Critical CVE-2026-1001: x')), /2 release lines/);
  assert.equal(parsePost(post('Stable Channel Update for ChromeOS / ChromeOS Flex', '2026-12-08', 'Critical CVE-2026-1001')), null, 'ChromeOS is not the desktop');
  // each entity decoded once: "&amp;#39;" is the text "&#39;", not an apostrophe (CodeQL on PR #86)
  assert.equal(text('a&amp;#39;b &#39;c'), "a&#39;b 'c");
});

test('CR2 scope (critical, in the wild, or CISA\'s catalog) and the first fixed build per line, the earliest day', () => {
  const posts = [
    // newest first, as the feed gives them: a later Extended Stable build that lists the flaw again is not its first fix
    parsePost(post('Extended Stable Update for Desktop', '2026-12-15', 'Chrome 156.0.8078.160 Critical CVE-2026-1001: a')),
    parsePost(post('Stable Channel Update for Desktop', '2026-12-08', 'Chrome 159.0.8154.58/.59 Critical CVE-2026-1001: a High CVE-2026-1002: b High CVE-2026-1004: d')),
    parsePost(post('Extended Stable Update for Desktop', '2026-12-08', 'Chrome 156.0.8078.149 Critical CVE-2026-1001: a')),
    parsePost(post('Stable Channel Update for Desktop', '2026-11-20', 'Chrome 158.0.8127.88 High CVE-2026-1003: c. Google is aware that an exploit for CVE-2026-1003 exists in the wild.')),
  ];
  const { items, releases } = itemsOf(posts, new Set(['CVE-2026-1004']));
  assert.deepEqual(items.map((i) => [i.cve, i.fixed, i.date]), [['CVE-2026-1001', { 159: '159.0.8154.58', 156: '156.0.8078.149' }, '2026-12-08'], ['CVE-2026-1003', { 158: '158.0.8127.88' }, '2026-11-20'], ['CVE-2026-1004', { 159: '159.0.8154.58' }, '2026-12-08']]);
  assert.ok(!items.some((i) => i.cve === 'CVE-2026-1002'), 'high, not exploited, not in the catalog: out of scope');
  assert.equal(releases.length, 5);
});

test('CR3 the read is whole or it stops: paged back past the window, newest first, no short page before the window', async () => {
  const mk = (dates) => ({ feed: { 'openSearch$totalResults': { $t: '99' }, entry: dates.map((d) => post('Stable Channel Update for Desktop', d, 'Chrome 159.0.8154.58 Critical CVE-2026-1001: x')) } });
  const full = (from) => Array.from({ length: PAGE }, (_, i) => `2026-12-${String(28 - i).padStart(2, '0')}`).map((d) => (from ? d.replace('2026-12', from) : d));
  const pages = [mk(full()), mk(full('2026-05'))];
  let n = 0;
  const r = await readChrome(async () => pages[n++], '2026-12-01');
  assert.deepEqual([r.read, r.inWindow, r.oldest, n], [50, 25, '2026-05-04', 2]);
  n = 0;
  await assert.rejects(readChrome(async () => [mk(full().slice(0, 10)), mk(full('2026-05'))][n++], '2026-11-01'), /short page/);
  n = 0;
  await assert.rejects(readChrome(async () => [mk([...full()].reverse()), mk(full('2026-05'))][n++], '2026-12-01'), /out of order/);
});

test('CR4 the judge: same line by its fix, an older line EXPOSED, a newer line only by a build published after the fix', () => {
  const table = { product: 'Chrome', vendor: 'Google', scope: 'rated critical', since: '2026-06-09', latestText: 'update', fixes: [
    { cve: 'CVE-2026-2001', date: '2026-11-09', fixed: { 157: '157.0.8103.50', 156: '156.0.8078.96' } },
  ], releases: [{ v: '158.0.8127.18', date: '2026-11-04' }, { v: '158.0.8127.20', date: '2026-11-09' }, { v: '158.0.8127.36', date: '2026-11-12' }] };
  const r = { fixTable: table };
  const s = (v) => judgeVersion(v, r).status;
  assert.equal(s('157.0.8103.50'), 'SAFE');
  assert.equal(s('157.0.8103.49'), 'EXPOSED');
  assert.equal(s('157.0.8103.50-beta'), 'EXPOSED', 'a pre-release of the fixed build is below it');
  assert.equal(s('156.0.8078.96'), 'SAFE');
  assert.equal(s('155.0.9999.1'), 'EXPOSED', 'an older line, never patched');
  assert.equal(s('158.0.8127.18'), 'REVIEW', 'Early Stable of 4 Nov: published before the fix');
  assert.equal(s('158.0.8127.20'), 'REVIEW', 'published the same day as the fix: whether it was cut before it is not known');
  assert.equal(s('158.0.8127.36'), 'SAFE', 'a 158 build published after the fix, at this version');
  assert.equal(s('158.0.8127.40'), 'SAFE');
  assert.equal(s('160.0.1.1'), 'REVIEW', 'a line no build of which was published after the fix');
  const e = judgeVersion('157.0.8103.49', r);
  assert.match(e.reason, /lacks the fixes for 1 flaw rated critical: CVE-2026-2001; update$/);
  assert.deepEqual(e.fixedLater.map((f) => f.cve), ['CVE-2026-2001']);
  // exploited first among the five named
  const many = { fixTable: { ...table, fixes: [...Array.from({ length: 6 }, (_, i) => ({ cve: `CVE-2026-300${i}`, date: '2026-11-10', fixed: { 157: '157.0.8103.60' } })), { cve: 'CVE-2026-3999', kev: true, date: '2026-06-10', fixed: { 150: '150.0.1.1', 157: '157.0.8103.60' } }] } };
  assert.match(judgeVersion('157.0.8103.59', many).reason, /lacks the fixes for 7 flaws rated critical: CVE-2026-3999 \(exploited\), CVE-2026-3000, CVE-2026-3001, CVE-2026-3002, CVE-2026-3003 and 2 more/);
});

test('CR5 the real incident: Chrome below the newest fixes is EXPOSED, the newest builds are REVIEW (relaunch), never SAFE by size alone', () => {
  const t = V.fixTable;
  const stable = t.releases.filter((x) => x.v.startsWith('159.')).map((x) => x.v);
  assert.ok(t.fixes.length >= 100, `${t.fixes.length} flaws`);
  for (const f of t.fixes) assert.ok(Object.keys(f.fixed).length && /^\d{4}-\d{2}-\d{2}$/.test(f.date), f.cve);
  const newest = one('159.0.8154.113');
  assert.equal(newest.status, 'REVIEW', JSON.stringify(newest));
  assert.match(newest.reason, /as installed, has the fixes; if Chrome was open/);
  const prev = one('158.0.8127.108');
  assert.equal(prev.status, 'EXPOSED');
  assert.match(prev.reason, /^Google Chrome 158\.0\.8127\.108 lacks the fixes for \d+ flaws Google rated critical or exploited: CVE-/);
  assert.ok(prev.fixedLater.every((f) => f.fixed['159']), 'the 158 line lacks only the 159 fixes');
  assert.equal(one('140.0.7000.1').status, 'EXPOSED');
  assert.equal(one('170.0.1.1').status, 'REVIEW', 'a line Google has not published');
  assert.ok(stable.length, 'the snapshot has 159 builds');
  // the dpkg record is judged by the table too, not the old minVersion
  assert.ok(!V.files.some((f) => f.rule || f.reviewAbove), 'every file is judged by the table');
});

test('CR6 the generator: chrome-2026-11\'s flaws stay there; a KEV flaw without its catalog row stops it', () => {
  const elsewhere = namedCves(join(ROOT, 'lib', 'incidents'));
  const mine = new Set(INC.versionFiles.fixTable.fixes.map((f) => f.cve));
  for (const c of ['CVE-2026-125350', 'CVE-2026-85046', 'CVE-2026-87491']) assert.ok(!mine.has(c) && elsewhere.get(c)?.includes('chrome-2026-11'), c);
  const snap = { since: '2026-06-09', read: 'x', chrome: [{ cve: 'CVE-2026-1001', severity: 'Critical', kev: true, date: '2026-12-01', fixed: { 159: '159.0.1.1' } }], chromeReleases: [{ v: '159.0.1.1', date: '2026-12-01', channel: 'Stable Channel' }] };
  assert.throws(() => build(snap, { kevRows: [] }), /CVE-2026-1001 is in CISA's catalog/);
  assert.deepEqual(build(snap, { kevRows: [{ cve: 'CVE-2026-1001', vendorProject: 'Google', product: 'Chromium', dateAdded: '2026-12-02', dueDate: '2026-12-16' }] }).kev, [{ cve: 'CVE-2026-1001', vendorProject: 'Google', product: 'Chromium', dateAdded: '2026-12-02', dueDate: '2026-12-16' }]);
});

test('CR7 the coverage check: without chrome-releases the critical Chrome flaws are gaps; with it, none', () => {
  const today = SNAP.read.slice(0, 10);
  const named = namedCves(join(ROOT, 'lib', 'incidents'));
  const ok = check({ snapshot: SNAP, named, declined: DECLINED, today });
  assert.equal(ok.gaps.filter((g) => g.source === 'chrome-releases').length, 0);
  const without = new Map([...named].map(([k, v]) => [k, v.filter((i) => i !== 'chrome-releases')]).filter(([, v]) => v.length));
  const r = check({ snapshot: SNAP, named: without, declined: DECLINED, today });
  assert.equal(r.gaps.filter((g) => g.source === 'chrome-releases').length, INC.versionFiles.fixTable.fixes.length);
  // a snapshot that kept fewer flaws than were in scope is not a complete read
  const short = { ...SNAP, chrome: SNAP.chrome.slice(1) };
  assert.match(check({ snapshot: short, named, declined: DECLINED, today }).why.join('\n'), /chrome-releases: \d+ flaws kept, \d+ were in scope/);
});

test('CR8 end to end: wardlatch --incident chrome-releases on a home with Chrome 158.0.8127.107 says EXPOSED and names the flaws', () => {
  const home = fresh('home');
  const f = join(home, 'Applications', 'Google Chrome.app', 'Contents', 'Info.plist');
  mkdirSync(dirname(f), { recursive: true });
  writeFileSync(f, plist('158.0.8127.107'));
  const { NODE_OPTIONS, ...rest } = process.env;
  const run = () => spawnSync(process.execPath, ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs'), BIN, '--incident', 'chrome-releases', '--json'], { encoding: 'utf8', env: { ...rest, HOME: home, PATH: fresh(`p-${Math.random()}`), WARDLATCH_TEST_OWN_DIR: dir } });
  let r = run();
  const j = JSON.parse(r.stdout);
  const row = j.results.find((x) => x.path.startsWith(home));
  assert.equal(row.status, 'EXPOSED', r.stdout);
  assert.ok(row.fixedLater.length > 0);
  assert.notEqual(r.status, 0);
  writeFileSync(f, plist('159.0.8154.113'));
  r = run();
  assert.equal(JSON.parse(r.stdout).results.find((x) => x.path.startsWith(home)).status, 'REVIEW');
});
