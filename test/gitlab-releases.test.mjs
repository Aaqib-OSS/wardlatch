// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Coverage phase 3c (vendor bulletins, 9 Dec 2026): GitLab's patch releases, read whole (gitlab-releases), and the
// generated gitlab-releases incident, which judges a self-managed GitLab by GitLab's own Impacted Versions and later
// backports (lib/binaries.mjs judgeFixTable, `ranges`).
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseFeed, parseImpacted, parsePage, itemsOf, text } from '../scripts/coverage/gitlab.mjs';
import { build } from '../scripts/coverage/gitlab-incident.mjs';
import { check, namedCves } from '../scripts/coverage/check.mjs';
import { checkVersionFiles } from '../lib/installs.mjs';
import { judgeVersion } from '../lib/binaries.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'gitlab-releases.json'), 'utf8'));
const SNAP = JSON.parse(readFileSync(join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json'), 'utf8'));
const DECLINED = JSON.parse(readFileSync(join(ROOT, 'scripts', 'coverage', 'declined.json'), 'utf8'));
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-gitlabrel-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
const page = (body) => `<html><body><nav>CVE-2026-9999 in the menu is outside main</nav><main>${body}</main></body></html>`;
const V = INC.versionFiles;
const at = (v, edition = 'ee', path = '/opt/gitlab/version-manifest.txt') => {
  const root = join(dir, `g-${v}-${Math.random()}`);
  const f = join(root, path);
  mkdirSync(dirname(f), { recursive: true });
  writeFileSync(f, path.endsWith('version-manifest.txt') ? `gitlab-${edition} ${v}\n\ncomponent-x 1.0\n` : `${v}\n`);
  const rows = checkVersionFiles(V, { root });
  assert.equal(rows.length, 1, JSON.stringify(rows));
  return rows[0];
};

test('GL1 Impacted Versions as GitLab writes them, and a line this parser does not know stops it', () => {
  assert.deepEqual(parseImpacted('GitLab CE/EE: all versions from 18.7 before 18.11.12, 19.0 before 19.0.9, and 19.3 before 19.3.2', 'x'),
    { product: 'GitLab CE/EE', ranges: [{ from: '18.7', before: '18.11.12' }, { from: '19.0', before: '19.0.9' }, { from: '19.3', before: '19.3.2' }] });
  assert.deepEqual(parseImpacted('GitLab CE/EE: all versions before 19.4.10, 19.5 before 19.5.8, and 19.6 before 19.6.1', 'x').ranges[0], { from: '0', before: '19.4.10' });
  assert.deepEqual(parseImpacted('GitLab CE/EE: all versions from 17.11 before 19.2.8, all 19.3 versions, and 19.4 before 19.4.2', 'x').ranges[1], { from: '19.3', before: '19.4', wholeLine: true });
  assert.equal(parseImpacted('GitLab AI Gateway: all versions from 18.1.6 before 19.2.4', 'x').product, 'GitLab AI Gateway');
  assert.throws(() => parseImpacted('GitLab CE/EE: versions 19.1 through 19.2', 'x'), /does not read/);
  assert.throws(() => parseImpacted('GitLab CE/EE: all versions from 19.1 up to 19.2.3', 'x'), /does not read/);
});

test('GL2 a page: detail sections with CVSS, a bundled library rated Critical in the table, backport sentences; an unplaced CVE stops it', () => {
  const p = parsePage(page(`Table of security fixes Title Severity CVE-2026-2002 (vulnerability in ruby ) Critical
    CVE-2026-2001 - Incorrect Authorization issue in pipelines impacts GitLab CE/EE GitLab has remediated an issue. Impacted Versions: GitLab CE/EE: all versions from 18.1 before 19.4.12, and 19.5 before 19.5.10. Action required: update Runner to version 19.5.1 CVSS 9.1 ( CVSS:3.1/AV:N ) Thanks someone
    CVE-2026-2002 (vulnerability in ruby ) This release addresses CVE-2026-2002 by updating Ruby. Impacted Versions: GitLab CE/EE: all versions before 19.4.10, and 19.5 before 19.5.8 Bug fixes 19.5.8
    Update : we backported the fix for CVE-2026-2002 to versions 19.3.10, 19.2.11, and 18.11.15 of GitLab.
    Dependency updates Git ( CVE-2026-2003 ): backported to GitLab versions 19.2.11 and 19.1.11 (previously included in 19.5.4 ).`), 'x');
  assert.deepEqual(p.flaws.map((f) => [f.cve, f.cvss, f.critical, f.ranges.length]), [['CVE-2026-2001', 9.1, true, 2], ['CVE-2026-2002', null, true, 2]]);
  assert.deepEqual(p.flaws[0].ranges[1], { from: '19.5', before: '19.5.10' }, 'the line ends at its full stop, before "Action required"');
  assert.deepEqual(p.mentions, [{ cve: 'CVE-2026-2002', versions: ['19.3.10', '19.2.11', '18.11.15'] }, { cve: 'CVE-2026-2003', versions: ['19.2.11', '19.1.11'] }]);
  assert.throws(() => parsePage(page('Security fixes CVE-2026-2004 is mentioned and nothing else.'), 'x'), /CVE-2026-2004/);
  // the line between in and out of scope: 9.0 is critical, 8.9 is not
  const edge = parsePage(page('CVE-2026-2006 - A impacts GitLab CE/EE Impacted Versions: GitLab CE/EE: all versions before 19.6.1 CVSS 9.0 ( x ) CVE-2026-2007 - B impacts GitLab CE/EE Impacted Versions: GitLab CE/EE: all versions before 19.6.1 CVSS 8.9 ( x )'), 'x');
  assert.deepEqual(edge.flaws.map((f) => [f.cve, f.critical]), [['CVE-2026-2006', true], ['CVE-2026-2007', false]]);
  // linear time on a long run of text with no full stop (the CodeQL lesson of PR #85)
  const t = process.hrtime.bigint();
  assert.throws(() => parsePage(page(`CVE-2026-2005 ${'word '.repeat(20000)}`), 'x'), /CVE-2026-2005/);
  assert.ok(process.hrtime.bigint() - t < 2_000_000_000n);
});

test('GL3 scope and merging: CVSS 9.0 or more, Critical in the table, or CISA; backports from later pages; the first day', () => {
  const pages = [
    { date: '2026-11-25', url: 'b', flaws: [], mentions: [{ cve: 'CVE-2026-2002', versions: ['19.2.11'] }] },
    { date: '2026-11-20', url: 'a', flaws: [
      { cve: 'CVE-2026-2001', cvss: 9.0, critical: true, product: 'GitLab CE/EE', ranges: [{ from: '0', before: '19.6.1' }] },
      { cve: 'CVE-2026-2002', cvss: null, critical: true, product: 'GitLab CE/EE', ranges: [{ from: '0', before: '19.4.10' }] },
      { cve: 'CVE-2026-2003', cvss: 8.9, critical: false, product: 'GitLab CE/EE', ranges: [{ from: '0', before: '19.6.1' }] },
      { cve: 'CVE-2026-2004', cvss: 6.5, critical: false, product: 'GitLab CE/EE', ranges: [{ from: '0', before: '19.6.1' }] }], mentions: [] },
  ];
  const items = itemsOf(pages, new Set(['CVE-2026-2004']));
  assert.deepEqual(items.map((i) => [i.cve, i.date, i.backports, i.kev ?? false]), [['CVE-2026-2001', '2026-11-20', [], false], ['CVE-2026-2002', '2026-11-20', ['19.2.11'], false], ['CVE-2026-2004', '2026-11-20', [], true]]);
  // a CVE CISA lists that GitLab only mentions, with no Impacted Versions, can't be judged: the read stops
  assert.throws(() => itemsOf([{ date: '2026-11-25', url: 'b', flaws: [], mentions: [{ cve: 'CVE-2026-2009', versions: ['19.2.11'] }] }], new Set(['CVE-2026-2009'])), /CVE-2026-2009/);
  // script and style in any case are dropped before CVE numbers are looked for (CodeQL on PR #87)
  assert.equal(text('a<SCRIPT type="x">CVE-2026-1 &amp;</Script >b<STYLE>CVE-2026-2</style>c').trim(), 'a b c');
  assert.equal(text("a<script>CVE-2026-3</script\t\n bar>b<style>CVE-2026-4</style foo>c").trim(), "a b c");   // CodeQL on PR #87: end tags with junk before the >
  assert.equal(parseFeed('<feed><entry><title>GitLab Patch Release: 19.6.3</title><link href="https://x.test/p"/><updated>2026-12-09T00:00:00Z</updated></entry></feed>')[0].date, '2026-12-09');
  assert.throws(() => parseFeed('<feed><entry><title>t</title><updated>2026-12-09T00:00:00Z</updated></entry></feed>'), /without a link/);
});

test('GL4 the judge: in a range is missing, unless a backport on the same line is at or below the version', () => {
  const r = { fixTable: { product: 'GitLab', vendor: 'GitLab', scope: 'rated critical', since: '2026-06-09T00:00:00Z', latestText: 'upgrade', fixes: [
    { cve: 'CVE-2026-3001', date: '2026-11-10', ranges: [{ from: '16.2', before: '19.3.8' }, { from: '19.4', before: '19.4.6' }], backports: ['19.2.11', '18.11.15'] },
    { cve: 'CVE-2026-3002', date: '2026-10-12', ranges: [{ from: '19.3', before: '19.4', wholeLine: true }] },
  ] } };
  const s = (v) => judgeVersion(v, r).status;
  assert.equal(s('16.1.9'), 'SAFE', 'older than the affected range');
  assert.equal(s('19.2.10'), 'EXPOSED');
  assert.equal(s('19.2.11'), 'SAFE', 'the backport to 19.2');
  assert.equal(s('19.2.11-ee'), 'SAFE', 'an edition suffix is not a pre-release');
  assert.equal(s('19.2.11-rc1'), 'EXPOSED', 'a pre-release of the backport is below it');
  assert.equal(s('19.1.20'), 'EXPOSED', 'a line with no backport stays in the range');
  assert.equal(s('19.3.9'), 'EXPOSED', 'the whole 19.3 line: no fix on it');
  assert.equal(s('19.3.8'), 'EXPOSED', 'past CVE-3001\'s fix, still on the 19.3 line of CVE-3002');
  assert.equal(s('19.4.5'), 'EXPOSED');
  assert.equal(s('19.4.6'), 'SAFE');
  assert.equal(s('19.4.6-rc1'), 'EXPOSED', 'a pre-release of the range\'s end is still in it');
  assert.equal(s('19.5.0'), 'SAFE', 'a line GitLab does not list as affected');
  const e = judgeVersion('19.2.10', r);
  assert.deepEqual(e.fixedLater.map((f) => [f.cve, f.backports]), [['CVE-2026-3001', ['19.2.11', '18.11.15']]]);
});

test('GL5 the real incident on a GitLab install: by version-manifest.txt, and the self-compiled copy REVIEW when fixed', () => {
  assert.ok(V.fixTable.fixes.length >= 5);
  for (const f of V.fixTable.fixes) assert.ok(f.ranges.length && /^\d{4}-\d{2}-\d{2}$/.test(f.date), f.cve);
  const old = at('19.6.0');
  assert.equal(old.status, 'EXPOSED');
  assert.match(old.reason, /^GitLab 19\.6\.0 lacks the fixes for \d+ flaws? GitLab rated critical: .*CVE-2026-132825/);
  assert.equal(at('19.6.4').status, 'SAFE');
  assert.equal(at('19.6.3').status, 'EXPOSED', 'CVE-2026-151084, fixed in 19.6.4 on 15 Dec 2026');
  assert.equal(at('19.4.13').status, 'SAFE', 'every flaw fixed or backported on 19.4 by 19.4.13');
  assert.equal(at('19.2.11').status, 'EXPOSED', 'CVE-2026-151084 has no 19.2 backport');
  assert.equal(at('19.2.10').status, 'EXPOSED');
  assert.equal(at('18.10.5').status, 'EXPOSED', 'an end-of-life line');
  assert.equal(at('19.6.4', 'ce', '/home/git/gitlab/VERSION').status, 'REVIEW', 'self-compiled: bundled libraries are its own');
});

test('GL6 the generator: AI Gateway flaws left out; a flaw is left to another incident only when that one reads GitLab', () => {
  const mine = new Set(V.fixTable.fixes.map((f) => f.cve));
  assert.ok(!mine.has('CVE-2026-90970'), 'the AI Gateway');
  assert.ok(mine.has('CVE-2026-105437'), 'git-2026-11 reads the system git, not GitLab\'s');
  for (const c of ['CVE-2026-85706', 'CVE-2026-97229', 'CVE-2026-110264']) assert.ok(!mine.has(c), `${c} is gitlab-2026-10's`);
  const snap = { since: '2026-06-09', read: 'x', gitlab: [{ cve: 'CVE-2026-4001', product: 'GitLab CE/EE', kev: true, date: '2026-12-01', ranges: [{ from: '0', before: '19.6.1' }], backports: [] }] };
  assert.throws(() => build(snap, { kevRows: [] }), /CVE-2026-4001 is in CISA's catalog/);
  assert.equal(build(snap, { kevRows: [{ cve: 'CVE-2026-4001', vendorProject: 'GitLab', product: 'CE/EE', dateAdded: '2026-12-02', dueDate: '2026-12-05' }] }).kev.length, 1);
  assert.throws(() => build({ ...snap, gitlab: [{ ...snap.gitlab[0], product: 'GitLab AI Gateway' }] }), /no GitLab CE\/EE flaws/);
});

test('GL7 the coverage check: without gitlab-releases its flaws are gaps; the AI Gateway is declined; a page left unread is INCOMPLETE', () => {
  const today = SNAP.read.slice(0, 10);
  const named = namedCves(join(ROOT, 'lib', 'incidents'));
  const ok = check({ snapshot: SNAP, named, declined: DECLINED, today });
  assert.equal(ok.gaps.length, 0, JSON.stringify(ok.gaps.map((g) => g.key)));
  assert.ok(ok.declined.some((d) => d.key === 'CVE-2026-90970'));
  const without = new Map([...named].map(([k, v]) => [k, v.filter((i) => i !== 'gitlab-releases')]).filter(([, v]) => v.length));
  const r = check({ snapshot: SNAP, named: without, declined: DECLINED, today });
  // every flaw only this incident names becomes a gap (git's CVE-2026-105437 is also named by git-2026-11, for the
  // system's git, so the count of names keeps it)
  const only = V.fixTable.fixes.filter((f) => !without.has(f.cve)).map((f) => f.cve).sort();
  assert.ok(only.length >= 4);
  assert.deepEqual(r.gaps.filter((g) => g.source === 'gitlab-releases').map((g) => g.key).sort(), only);
  const src = SNAP.sources.map((s) => (s.id === 'gitlab-releases' ? { ...s, pagesRead: s.pagesRead - 1 } : s));
  assert.match(check({ snapshot: { ...SNAP, sources: src }, named, declined: DECLINED, today }).why.join('\n'), /gitlab-releases: \d+ pages read, the feed lists \d+/);
});
