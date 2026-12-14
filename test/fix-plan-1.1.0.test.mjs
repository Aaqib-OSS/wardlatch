// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// `wardlatch fix` (docs/FIX.md): the planner in lib/fix.mjs, read as pure functions. The incident files are the real
// ones in lib/incidents/ (vite-2026-12 with its `install` 8.2.6 on the 8.2 line, react-rsc-2026-11), plus small
// synthetic incidents where the real ones have no such case (a two-incident chain, a range with no fixed release, a
// fixed version listed as malicious). The file system is in memory ({ read, exists, home }) and every lockfile is
// written here: no npm, no network, no real project. Each case carries a control: the same input with the one
// condition taken away, so a test that passes is one that could have failed.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { rulesFor, maliciousFor, rangeHolding, lineOf, targetFor, npmDirect, npmCopies, npmrcsAbove, planFixes, installArgs, REGISTRY } from '../lib/fix.mjs';
import { judgePinned } from '../lib/lockfiles.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC_DIR = join(ROOT, 'lib', 'incidents');
const load = (f) => JSON.parse(readFileSync(join(INC_DIR, f), 'utf8'));
const VITE = load('vite-2026-12.json');
const RSC = load('react-rsc-2026-11.json');
const MAL = load('malicious-packages.json');
const REAL = [VITE, RSC, MAL];
// every lockfile incident Wardlatch ships, for the property loop: a 'run' target must be SAFE against all of them
const ALL_LOCK = readdirSync(INC_DIR).filter((f) => f.endsWith('.json')).map(load).flatMap((j) => (Array.isArray(j) ? j : [j])).filter((i) => i?.type === 'lockfiles' && i.lockfiles?.packages);

// a synthetic lockfile incident: one package, the ranges given
const inc = (id, name, ranges, extra = {}) => ({ id, type: 'lockfiles', lockfiles: { packages: [{ name, source: `synthetic ${id}`, ranges }] }, ...extra });
const malList = (id, name, versions) => ({ id, type: 'lockfiles', lockfiles: { malicious: true, packages: [{ name, mal: ['MAL-0'], versions }] } });

// ---------- the in-memory project ----------
const HOME = '/Users/someone';
const PROJ = `${HOME}/code/app`;
/** A project with an npm lockfile of version 3 pinning `name` at `version`, installed once at the top, named in the
 *  root's devDependencies with `spec`. Options change one thing each. → { results, fs, file } */
function project({ name = 'vite', version = '8.3.6', spec = '8.3.6', field = 'devDependencies', dir = PROJ, lockName = 'package-lock.json', lockfileVersion = 3, pkgJson = true, pkgExtra = {}, packages, files = {}, home = HOME, incident = 'vite-2026-12', kind = 'lockfile', lockText } = {}) {
  const root = { name: 'app', version: '1.0.0', [field]: { [name]: spec } };
  // every entry as npm writes one from its registry (lib/fix.mjs prints a tree with any other source)
  const fromRegistry = (ps) => Object.fromEntries(Object.entries(ps).map(([k, e]) => [k, k && !e.link && !e.resolved ? { ...e, resolved: 'https://registry.npmjs.org/' + k.replace(/^.*node_modules\//, '') + '/-/x-' + e.version + '.tgz', integrity: 'sha512-x' } : e]));
  const lock = { name: 'app', version: '1.0.0', lockfileVersion, requires: true, packages: packages ? fromRegistry(packages) : { '': root, [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: 'sha512-x', ...(field === 'devDependencies' ? { dev: true } : {}) } } };
  const file = `${dir}/${lockName}`;
  const disk = { [file]: lockText !== undefined ? lockText : JSON.stringify(lock), ...(pkgJson ? { [`${dir}/package.json`]: JSON.stringify({ name: 'app', version: '1.0.0', [field]: { [name]: spec }, ...pkgExtra }) } : {}), ...files };
  const fs = { read: (p) => (Object.hasOwn(disk, p) ? disk[p] : null), exists: (p) => Object.hasOwn(disk, p), home };
  const results = [{ status: 'EXPOSED', kind, incident, file, name, version, fix: 'update it' }];
  return { results, fs, file, disk };
}
const only = (plan) => { assert.equal(plan.length, 1, JSON.stringify(plan)); return plan[0]; };

// ---------- targetFor ----------
test('vite-2026-12 carries install 8.2.6 on the 8.2 line (the fix 8.2.5 was never on npm)', () => {
  const r = VITE.lockfiles.packages.find((p) => p.name === 'vite').ranges.find((x) => x.introduced === '8.2.0');
  assert.equal(r.fixed, '8.2.5'); assert.equal(r.install, '8.2.6');
  // control: no other range carries an install
  assert.equal(VITE.lockfiles.packages.find((p) => p.name === 'vite').ranges.filter((x) => x.install).length, 1);
});

test('targetFor: vite 8.3.6 → 8.3.7; 8.3.7 itself is in no range (control)', () => {
  assert.deepEqual(targetFor('vite', '8.3.6', REAL), { target: '8.3.7', because: ['vite-2026-12'] });
  assert.equal(targetFor('vite', '8.3.7', REAL).target, undefined);
  assert.match(targetFor('vite', '8.3.7', REAL).why, /in no affected range/);
});

test('targetFor: vite 8.2.0 → 8.2.6 (the install), not 8.2.5', () => {
  assert.equal(targetFor('vite', '8.2.0', REAL).target, '8.2.6');
  assert.equal(targetFor('vite', '8.2.4', REAL).target, '8.2.6');
  // control: without the install field the same planner says 8.2.5, so the field is what moved it
  const bare = structuredClone(VITE); delete bare.lockfiles.packages[0].ranges[3].install;
  assert.equal(targetFor('vite', '8.2.0', [bare]).target, '8.2.5');
});

test('targetFor: vite 5.4.10 → 6.4.6 is a new release line, flagged and never run', () => {
  const t = targetFor('vite', '5.4.10', REAL);
  assert.equal(t.target, '6.4.6'); assert.equal(t.newLine, true); assert.match(t.why, /new release line/);
  // control: 6.0.0 → 6.4.6 is the same line
  assert.equal(targetFor('vite', '6.0.0', REAL).newLine, undefined);
  const p = only(planFixes(project({ version: '5.4.10', spec: '5.4.10' }).results, REAL, project().fs));
  assert.equal(p.status, 'print'); assert.equal(p.target, '6.4.6'); assert.equal(p.command, undefined);
});

test('targetFor: a two-incident chain steps to the highest fix (1.1.0 → 1.1.2 → 1.1.10)', () => {
  const A = inc('a', 'pkg', [{ introduced: '1.1.0', fixed: '1.1.2' }]);
  const B = inc('b', 'pkg', [{ introduced: '1.1.2', fixed: '1.1.10' }]);
  const t = targetFor('pkg', '1.1.0', [A, B]);
  assert.equal(t.target, '1.1.10'); assert.deepEqual(t.because.sort(), ['a', 'b']);
  // control: with A alone the target is 1.1.2; 1.1.10 sorts above 1.1.2 numerically, not as text
  assert.equal(targetFor('pkg', '1.1.0', [A]).target, '1.1.2');
  // order of the incidents does not matter
  assert.equal(targetFor('pkg', '1.1.0', [B, A]).target, '1.1.10');
});

test('targetFor: two ranges hold at once: the step is to the highest fix, never through a lower one', () => {
  // stepping to the lower fix (1.0.5) would land in C, which has no fix; the highest (1.0.8) is past it
  const A = inc('a', 'pkg', [{ introduced: '1.0.0', fixed: '1.0.5' }]);
  const B = inc('b', 'pkg', [{ introduced: '1.0.0', fixed: '1.0.8' }]);
  const C = inc('c', 'pkg', [{ introduced: '1.0.5', lastAffected: '1.0.6' }]);
  const t = targetFor('pkg', '1.0.0', [A, B, C]);
  assert.equal(t.target, '1.0.8', JSON.stringify(t)); assert.deepEqual(t.because.sort(), ['a', 'b']);
  // control: without B the same input lands in C and gets a why
  assert.match(targetFor('pkg', '1.0.0', [A, C]).why, /c names no fixed release/);
});

test('targetFor: a chain longer than the step limit, or a fix that does not move past the version, gets a why', () => {
  const long = Array.from({ length: 60 }, (_, i) => inc(`s${i}`, 'pkg', [{ introduced: `1.0.${i}`, fixed: `1.0.${i + 1}` }]));
  const t = targetFor('pkg', '1.0.0', long);
  assert.equal(t.target, undefined, `a target still in a range: ${t.target}`); assert.match(t.why, /no fixed version was settled on/);
  assert.equal(targetFor('pkg', '1.0.0', long.slice(0, 40)).target, '1.0.40'); // control: under the limit it settles
  const back = inc('k', 'pkg', [{ introduced: '1.0.0', lastAffected: '1.0.9', fixed: '1.0.3' }]);
  assert.match(targetFor('pkg', '1.0.5', [back]).why, /do not move past 1\.0\.5/);
});

test('targetFor: a range with no fixed release (fixed null, noFixedRelease) gives a why, never a target', () => {
  for (const r of [{ introduced: '1.0.0', fixed: null }, { introduced: '1.0.0', fixed: '1.5.0', noFixedRelease: true }, { introduced: '1.0.0', lastAffected: '1.9.9' }]) {
    const t = targetFor('pkg', '1.2.0', [inc('n', 'pkg', [r])]);
    assert.equal(t.target, undefined, JSON.stringify(r)); assert.match(t.why, /names no fixed release/);
  }
  // control: a fixed release gives a target
  assert.equal(targetFor('pkg', '1.2.0', [inc('n', 'pkg', [{ introduced: '1.0.0', fixed: '1.5.0' }])]).target, '1.5.0');
  // a chain that reaches a no-fix range stops there too
  const t = targetFor('pkg', '1.0.0', [inc('a', 'pkg', [{ introduced: '1.0.0', fixed: '1.1.0' }]), inc('b', 'pkg', [{ introduced: '1.1.0', fixed: null }])]);
  assert.equal(t.target, undefined); assert.match(t.why, /1\.1\.0 is in a range b names no fixed release/);
});

test('targetFor: a target on a malicious list is refused', () => {
  const A = inc('a', 'pkg', [{ introduced: '1.0.0', fixed: '1.0.5' }]);
  const t = targetFor('pkg', '1.0.0', [A, malList('m', 'pkg', ['1.0.5'])]);
  assert.equal(t.target, undefined); assert.match(t.why, /malicious-package list \(m\)/);
  assert.match(targetFor('pkg', '1.0.0', [A, malList('m', 'pkg', null)]).why, /malicious/);
  // control: a list naming another release, or another package, does not block
  assert.equal(targetFor('pkg', '1.0.0', [A, malList('m', 'pkg', ['1.0.4'])]).target, '1.0.5');
  assert.equal(targetFor('pkg', '1.0.0', [A, malList('m', 'other', null)]).target, '1.0.5');
  // and a malicious list is never read as a version rule
  assert.deepEqual(rulesFor('pkg', [malList('m', 'pkg', null)]), []);
  assert.deepEqual(maliciousFor('pkg', '1.0.5', [A, malList('m', 'pkg', ['1.0.5'])]), ['m']);
});

test('targetFor: a version that is not a plain release gets a why', () => {
  for (const v of ['8.3.6-beta.1', '^8.3.6', 'v8.3.6', '8.3', '', 'file:../vite', '8.3.6+build', undefined, null]) {
    const t = targetFor('vite', v, REAL);
    assert.equal(t.target, undefined, String(v)); assert.match(t.why, /not a plain release/);
  }
});

test('lineOf: the major, or major.minor below 1.0.0', () => {
  assert.equal(lineOf('8.3.6'), '8'); assert.equal(lineOf('0.4.44'), '0.4'); assert.equal(lineOf('0.0.3'), '0.0');
  assert.notEqual(lineOf('0.4.44'), lineOf('0.5.0')); // control: 0.x minors differ
  assert.equal(lineOf('1.2.3'), lineOf('1.9.0'));
  // a 0.x fix that crosses a minor is a new line
  const t = targetFor('pkg', '0.4.1', [inc('z', 'pkg', [{ introduced: '0.4.0', fixed: '0.5.0' }])]);
  assert.equal(t.newLine, true);
  assert.equal(targetFor('pkg', '0.4.1', [inc('z', 'pkg', [{ introduced: '0.4.0', fixed: '0.4.2' }])]).newLine, undefined);
});

test('rangeHolding: lastAffected is inclusive, fixed is exclusive, introduced inclusive', () => {
  const rule = { ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }, { introduced: '2.0.0', lastAffected: '2.1.0' }] };
  assert.ok(rangeHolding('1.0.0', rule)); assert.ok(rangeHolding('1.1.9', rule)); assert.equal(rangeHolding('1.2.0', rule), null);
  assert.ok(rangeHolding('2.1.0', rule)); assert.equal(rangeHolding('2.1.1', rule), null); assert.equal(rangeHolding('0.9.9', rule), null);
});

// ---------- planFixes ----------
test('planFixes: the one run case, a root direct exact devDependency', () => {
  const { results, fs } = project();
  const p = only(planFixes(results, REAL, fs));
  assert.equal(p.status, 'run', p.why); assert.equal(p.target, '8.3.7'); assert.equal(p.dir, PROJ);
  assert.deepEqual(p.command, ['install', 'vite@8.3.7', '--ignore-scripts', `--registry=${REGISTRY}`, '--save-exact', '--save-dev', '--prefix', PROJ]);
  assert.equal(REGISTRY, 'https://registry.npmjs.org/');
  // control: a caret spec in dependencies drops both flags
  const c = only(planFixes(...(({ results, fs }) => [results, REAL, fs])(project({ spec: '^8.3.6', field: 'dependencies' }))));
  assert.equal(c.status, 'run'); assert.ok(!c.command.includes('--save-exact')); assert.ok(!c.command.includes('--save-dev'));
  // SAFE and REVIEW rows plan nothing
  assert.deepEqual(planFixes(results.map((r) => ({ ...r, status: 'SAFE' })), REAL, fs), []);
});

const plan1 = (o, incidents = REAL) => { const { results, fs } = project(o); return only(planFixes(results, incidents, fs)); };
const printed = (o, re, incidents) => { const p = plan1(o, incidents); assert.equal(p.status, 'print', JSON.stringify(p)); assert.equal(p.command === undefined || /npmrc/.test(p.why), true); if (re) assert.match(p.why, re); return p; };

test('planFixes print: a row from a malicious-package list', () => {
  const M = malList('mal-x', 'vite', ['8.3.6']);
  printed({ incident: 'mal-x' }, /malicious is removed/, [...REAL, M]);
  assert.equal(plan1({ incident: 'vite-2026-12' }, [...REAL, M]).status, 'run'); // control
});

test('planFixes print: yarn and pnpm lockfiles, with the target named', () => {
  for (const [lockName, k] of [['yarn.lock', 'yarn'], ['pnpm-lock.yaml', 'pnpm']]) {
    const p = printed({ lockName }, new RegExp(`^${k} lockfiles are not updated`));
    assert.equal(p.target, '8.3.7');
  }
  assert.equal(plan1({ lockName: 'npm-shrinkwrap.json' }).status, 'run'); // control: the other npm lockfile name runs
  printed({ lockName: 'bun.lock' }, /this kind of lockfile is not updated/);
});

test('planFixes print: a finding that is not a lockfile row', () => {
  const { fs } = project();
  const p = only(planFixes([{ status: 'EXPOSED', kind: 'binary', incident: 'x', path: '/usr/bin/x', fix: 'update x' }], REAL, fs));
  assert.equal(p.status, 'print'); assert.match(p.why, /not a lockfile finding/); assert.deepEqual(p.fix, ['update x']);
});

test('planFixes print: two versions of the package in one lockfile', () => {
  const { results, fs, file } = project();
  const p = only(planFixes([...results, { ...results[0], version: '8.2.0' }], REAL, fs));
  assert.equal(p.status, 'print'); assert.match(p.why, /at 2 versions/);
  // control: the same version from two incidents is one copy
  assert.equal(only(planFixes([...results, { ...results[0], incident: 'other' }], REAL, fs)).status, 'run');
  void file;
});

test('planFixes print: transitive (not in the root deps)', () => {
  const packages = { '': { name: 'app', dependencies: { 'some-tool': '1.0.0' } }, 'node_modules/some-tool': { version: '1.0.0', dependencies: { vite: '^8.3.0' } }, 'node_modules/vite': { version: '8.3.6' } };
  const p = printed({ packages }, /not a direct dependency/);
  assert.match(p.why, /overrides/); assert.equal(p.target, '8.3.7');
});

test('planFixes print: a nested copy (a/node_modules/vite), also when it is the only copy', () => {
  const root = { name: 'app', devDependencies: { vite: '8.3.6' } };
  printed({ packages: { '': root, 'node_modules/vite': { version: '8.3.6' }, 'node_modules/a/node_modules/vite': { version: '8.3.6' } } }, /at 2 places/);
  printed({ packages: { '': root, 'node_modules/a/node_modules/vite': { version: '8.3.6' } } }, /installed at node_modules\/a\/node_modules\/vite/);
  printed({ packages: { '': root } }, /installed at 0 places/);
});

test('planFixes print: a workspace dependency', () => {
  const packages = { '': { name: 'app', workspaces: ['packages/*'] }, 'packages/web': { name: 'web', devDependencies: { vite: '8.3.6' } }, 'node_modules/web': { resolved: 'packages/web', link: true }, 'node_modules/vite': { version: '8.3.6' } };
  printed({ packages }, /dependency of a workspace \(packages\/web\)/);
  // the root and a workspace both naming it
  packages[''].devDependencies = { vite: '8.3.6' };
  printed({ packages }, /workspace/);
});

test('planFixes print: an overrides entry in package.json', () => {
  printed({ pkgExtra: { overrides: { vite: '8.3.6' } } }, /"overrides" entry for vite/);
  printed({ pkgExtra: { overrides: { 'some-tool': { vite: '8.3.6' } } } }, /overrides/);
  assert.equal(plan1({ pkgExtra: { overrides: { react: '19.0.0' } } }).status, 'run'); // control
});

test('planFixes print: lockfileVersion 1, or none', () => {
  printed({ lockfileVersion: 1 }, /lockfileVersion 1/);
  printed({ lockfileVersion: null }, /lockfileVersion unknown/);
  assert.equal(plan1({ lockfileVersion: 2 }).status, 'run'); // control
});

test('planFixes print: no package.json beside the lockfile', () => {
  printed({ pkgJson: false }, /no package.json beside/);
  printed({ pkgJson: false, files: { [`${PROJ}/package.json`]: '{ not json' } }, /no package.json beside/);
});

test('planFixes print: an unreadable lockfile', () => {
  printed({ lockText: null }, /could not be read/);
  printed({ lockText: '{ "lockfileVersion": 3, ' }, /could not be read/);
  printed({ lockText: '{"lockfileVersion":3}' }, /could not be read/); // no packages: a v1-shaped or empty file
});

test('planFixes print: an .npmrc in the project or a parent below HOME; one AT HOME does not block', () => {
  for (const at of [PROJ, `${HOME}/code`]) {
    const p = printed({ files: { [`${at}/.npmrc`]: 'registry=https://evil.example/' } }, new RegExp(`npm would read ${at}/.npmrc`));
    assert.ok(p.command.includes('--ignore-scripts')); // shown for the person to run
  }
  assert.equal(plan1({ files: { [`${HOME}/.npmrc`]: '' } }).status, 'run');
  assert.equal(plan1({ files: { ['/Users/.npmrc']: '' } }).status, 'run');
  assert.deepEqual(npmrcsAbove(PROJ, HOME, (p) => p === `${PROJ}/.npmrc` || p === `${HOME}/.npmrc`), [`${PROJ}/.npmrc`]);
  // a sibling whose name starts with HOME's is not under it: it is read as outside HOME, every folder up to /
  assert.deepEqual(npmrcsAbove('/Users/someone2/app', HOME, () => true), ['/Users/someone2/app/.npmrc', '/Users/someone2/.npmrc', '/Users/.npmrc', '/.npmrc']);
});

// BUG found 14 Dec 2026 and fixed the same day: npmrcsAbove stops
// at the first folder not under HOME, so a project outside HOME (/tmp, /srv, /Volumes/x) has NO folder looked at, not
// even its own, and its own .npmrc (registry=, git=, script-shell=) does not stop a 'run'. npm reads that file all the
// same. Drop `todo` once lib/fix.mjs walks to / for a dir outside HOME.
test('npmrcsAbove: a project outside HOME still has its own .npmrc found (and its parents up to /)', () => {
  const rc = (p) => p === '/srv/app/.npmrc' || p === '/srv/.npmrc';
  assert.deepEqual(npmrcsAbove('/srv/app', HOME, rc), ['/srv/app/.npmrc', '/srv/.npmrc']);
  const p = plan1({ dir: '/srv/app', files: { '/srv/app/.npmrc': 'registry=https://evil.example/' } });
  assert.equal(p.status, 'print', 'a project outside HOME with its own .npmrc must not run');
});

test('npmrcsAbove: with no home, every folder up to / is looked at', () => {
  assert.deepEqual(npmrcsAbove('/a/b', undefined, (p) => p === '/.npmrc' || p === '/a/b/.npmrc'), ['/a/b/.npmrc', '/.npmrc']);
});

test('npmDirect / npmCopies / installArgs read the lockfile shapes', () => {
  const lock = { packages: { '': { dependencies: { vite: '^8' } }, 'node_modules/vite': { version: '8.3.6' }, 'node_modules/x/node_modules/vite': { version: '7.0.0' }, 'node_modules/vitest': { version: '1.0.0' } } };
  assert.deepEqual(npmDirect(lock, 'vite'), [{ workspace: '', spec: '^8', dev: false }]);
  assert.deepEqual(npmCopies(lock, 'vite').map((c) => c.key), ['node_modules/vite', 'node_modules/x/node_modules/vite']);
  assert.deepEqual(installArgs('vite', '8.3.7', { spec: '~8.3.6', dev: false }, '/p'), ['install', 'vite@8.3.7', '--ignore-scripts', `--registry=${REGISTRY}`, '--prefix', '/p']);
});

// An optionalDependency: npm 11.20.0 keeps an existing dependency in the field it is in when no --save-* type flag is
// given (measured 14 Dec 2026: optionalDependencies {"vite":"8.3.6"} → {"vite":"8.3.7"}), so no flag is needed.
test('planFixes: an optionalDependency runs with no --save-dev', () => {
  const p = plan1({ field: 'optionalDependencies' });
  assert.equal(p.status, 'run'); assert.ok(!p.command.includes('--save-dev')); assert.ok(p.command.includes('--save-exact'));
});

// GAP found 14 Dec 2026, fixed the same day: a tilde spec. npm 11.20.0 writes save-prefix (^) for a range spec, so "~8.3.6" becomes "^8.3.7"
// (measured 14 Dec 2026): the command widens the range the project chose, from patch-only to minor. A command that
// keeps the person's range would pass `vite@~8.3.7`, or print instead.
test('planFixes: a tilde spec is not widened to a caret', () => {
  const p = plan1({ spec: '~8.3.6' });
  // fixed 14 Dec 2026: printed, never run (the person changes the spec to ~8.3.7); the control is a caret spec, which runs
  assert.equal(p.status, 'print'); assert.match(p.why, /asks for vite "~8\.3\.6", which npm would rewrite as "\^8\.3\.7"/);
  assert.equal(plan1({ spec: '^8.3.6' }).status, 'run');
});

// ---------- the property: a 'run' target is SAFE everywhere ----------
function rnd(seed) { let s = seed >>> 0; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32); }
test('property: every run target is SAFE by judgePinned against every lockfile incident naming the package', () => {
  const r = rnd(20261214);
  const pick = (n) => Math.floor(r() * n);
  let runs = 0, prints = 0;
  for (const [name, majors] of [['vite', [3, 4, 5, 6, 7, 8, 9]], ['react-server-dom-webpack', [18, 19, 20]]]) {
    const rules = ALL_LOCK.filter((i) => !i.lockfiles.malicious).flatMap((i) => i.lockfiles.packages.filter((p) => p.name === name).map((p) => ({ ...p, source: p.source ?? i.id })));
    const mal = ALL_LOCK.filter((i) => i.lockfiles.malicious).flatMap((i) => i.lockfiles.packages.filter((p) => p.name === name).map((p) => ({ ...p, malicious: true, source: i.id })));
    assert.ok(rules.length >= 1, `no rule names ${name}`);
    for (let k = 0; k < 2000; k++) {
      const v = `${majors[pick(majors.length)]}.${pick(6)}.${pick(12)}`;
      const exposed = rules.some((rule) => judgePinned(v, rule).status === 'EXPOSED');
      const { results, fs } = project({ name, version: v, spec: v, incident: name === 'vite' ? 'vite-2026-12' : 'react-rsc-2026-11' });
      const plan = exposed ? planFixes(results, ALL_LOCK, fs) : [];
      const t = targetFor(name, v, ALL_LOCK);
      if (!exposed) { assert.equal(t.target, undefined, `${name} ${v} is SAFE yet got target ${t.target}`); continue; }
      const p = only(plan);
      if (p.status !== 'run') { prints++; continue; }
      runs++;
      for (const rule of rules) assert.equal(judgePinned(p.target, rule).status, 'SAFE', `${name} ${v} → ${p.target} is not SAFE against ${rule.source}`);
      for (const rule of mal) assert.notEqual(judgePinned(p.target, rule).status, 'EXPOSED', `${name} ${p.target} is malicious`);
      assert.equal(lineOf(p.target), lineOf(v)); assert.ok(p.command.includes(`${name}@${p.target}`));
    }
  }
  assert.ok(runs > 100 && prints > 10, `the loop must see both kinds (runs ${runs}, prints ${prints})`);
});
