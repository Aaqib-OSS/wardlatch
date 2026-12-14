// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// `wardlatch fix`, the command (lib/fixcli.mjs, docs/FIX.md). The scan is the real one (this repo's bin, a child
// process, lockfile incidents only, offline); the person and npm are stand-ins: answers come from a list, and "npm" is
// a function that rewrites the lockfile as npm would (or wrongly, for the controls). No real npm runs here: what real
// npm 11.20.0 does with these commands was measured on 14 Dec 2026 and is recorded in docs/FIX.md.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, realpathSync, symlinkSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fixMain, realIo, managerEnv, cleanPath, npmFor, AUTOMATION } from '../lib/fixcli.mjs';
import { envFor, runSync } from '../lib/run.mjs';
import { openTerminal } from '../lib/files.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const INCIDENTS = readdirSync(join(ROOT, 'lib', 'incidents')).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', f), 'utf8')));
const REG = 'https://registry.npmjs.org/';
let dir;
before(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), 'wardlatch-fixcli-'))); });
after(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const fresh = (name) => { const d = join(dir, `${name}-${n++}`); mkdirSync(d, { recursive: true }); return d; };

// a project as npm leaves it: vite as an exact devDependency, installed once at the top
const project = (v = '8.3.6', { spec = v } = {}) => {
  const p = fresh('proj');
  writeFileSync(join(p, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', devDependencies: { vite: spec } }));
  writeFileSync(join(p, 'package-lock.json'), JSON.stringify({ name: 'demo', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'demo', version: '1.0.0', devDependencies: { vite: spec } }, 'node_modules/vite': { version: v, resolved: `${REG}vite/-/vite-${v}.tgz`, integrity: 'sha512-old', dev: true } } }, null, 2));
  return p;
};
// an npm install on PATH: bin/npm → lib/node_modules/npm/bin/npm-cli.js, with npm's package.json beside it
const npmInstall = (version = '10.9.0') => {
  const root = fresh('npm'), cli = join(root, 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js');
  mkdirSync(dirname(cli), { recursive: true }); writeFileSync(cli, '// stand-in\n');
  writeFileSync(join(root, 'lib', 'node_modules', 'npm', 'package.json'), JSON.stringify({ name: 'npm', version }));
  mkdirSync(join(root, 'bin')); symlinkSync(cli, join(root, 'bin', 'npm')); symlinkSync(process.execPath, join(root, 'bin', 'node'));
  return { pathDir: join(root, 'bin'), cli: realpathSync(cli) };
};
// "npm": writes the lockfile as npm 11.20.0 did (measured), or as told for a control
const npmThatWrites = (calls, { version = '8.3.7', resolved = (v) => `${REG}vite/-/vite-${v}.tgz`, integrity = 'sha512-new', status = 0 } = {}) => (node, args, opts) => {
  calls.push({ node, args, opts });
  const f = join(opts.cwd, 'package-lock.json'), lock = JSON.parse(readFileSync(f, 'utf8'));
  lock.packages['node_modules/vite'] = { version, resolved: resolved(version), ...(integrity ? { integrity } : {}), dev: true };
  lock.packages[''].devDependencies.vite = version;
  writeFileSync(f, JSON.stringify(lock, null, 2));
  return status;
};
// the scan as realIo() runs it (this bin, --json, --no-containers), with the test preload and a home of its own
const scan = (a) => {
  const { NODE_OPTIONS, ...rest } = process.env;
  const r = spawnSync(process.execPath, ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs'), BIN, '--json', '--no-containers', ...a], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...rest, HOME: fresh('scanhome'), WARDLATCH_TEST_OWN_DIR: dir } });
  try { const j = JSON.parse(r.stdout); return Array.isArray(j.results) ? j : null; } catch { return null; }
};
assert.equal(typeof realIo({ bin: BIN, incidents: INCIDENTS, version: 'test' }).scan, 'function');
const io = ({ proj, answers = [], interactive = true, env = {}, run = () => { throw new Error('npm must not run'); }, npm = npmInstall() } = {}) => {
  const lines = [];
  return {
    lines, bin: BIN, incidents: INCIDENTS, version: 'test', cwd: proj, interactive, scan, run,
    env: { HOME: fresh('home'), PATH: npm.pathDir, ...env },
    out: (t) => lines.push(String(t)),
    ask: async () => (answers.length ? answers.shift() : null),
  };
};
const text = (x) => x.lines.join('\n');

test('C1 the happy path: the plan, the typed confirmation, npm by its own cli with node, the new scan, FIXED IN THE LOCKFILE, exit 0', async () => {
  const proj = project(), npm = npmInstall(), calls = [];
  const x = io({ proj, npm, answers: ['vite@8.3.7'], run: npmThatWrites(calls), env: { NODE_OPTIONS: '--require /evil.js', npm_config_registry: 'https://evil.example/', NPM_CONFIG_GIT: '/evil', GIT_SSH_COMMAND: 'evil' } });
  assert.equal(await fixMain([], x), 0, text(x));
  assert.equal(calls.length, 1);
  const c = calls[0];
  assert.equal(c.node, realpathSync(process.execPath)); assert.equal(c.args[0], npm.cli);
  assert.deepEqual(c.args.slice(1), ['install', 'vite@8.3.7', '--ignore-scripts', `--registry=${REG}`, '--save-exact', '--save-dev', '--prefix', proj]);
  assert.equal(c.opts.cwd, proj);
  // nothing that can load code into npm or choose its registry or git is passed on
  for (const k of ['NODE_OPTIONS', 'npm_config_registry', 'NPM_CONFIG_GIT', 'GIT_SSH_COMMAND']) assert.equal(c.opts.env[k], undefined, k);
  assert.equal(c.opts.env.PATH, npm.pathDir);
  assert.match(text(x), /^TO RUN {3}vite 8\.3\.6 → 8\.3\.7/m);
  assert.match(text(x), /^FIXED IN THE LOCKFILE {2}vite 8\.3\.7 /m);
  assert.match(text(x), /changed in the lockfile: 1 entry \(vite 8\.3\.6 → 8\.3\.7\)/);
  assert.match(text(x), /rotate the keys and tokens it could read/);
  // the plan is printed in full before the first question
  assert.ok(text(x).indexOf('TO RUN') < text(x).indexOf(`In "${proj}"`));
});

test('C2 anything but the exact package@version is a no; the end of input stops every later question', async () => {
  for (const a of ['y', 'yes', 'Y', 'vite@8.3.6', ' vite@8.3.8', '']) {
    const x = io({ proj: project(), answers: [a] });
    assert.equal(await fixMain([], x), 1, a); assert.match(text(x), /skipped/); assert.match(text(x), /^NOT FIXED {2}vite /m);
  }
  const x = io({ proj: project(), answers: [] });
  assert.equal(await fixMain([], x), 1); assert.match(text(x), /input ended: nothing more is run/);
});

test('C3 nothing runs under CI or a coding agent, or outside an interactive terminal; the plan is still printed', async () => {
  for (const k of AUTOMATION) {
    const x = io({ proj: project(), answers: ['vite@8.3.7'], env: { [k]: '1' } });
    assert.equal(await fixMain([], x), 1, k); assert.match(text(x), new RegExp(`Nothing was run: ${k} is set`)); assert.match(text(x), /\$ npm install vite@8\.3\.7/);
  }
  const x = io({ proj: project(), answers: ['vite@8.3.7'], interactive: false });
  assert.equal(await fixMain([], x), 1); assert.match(text(x), /Nothing was run: this is not an interactive terminal/);
});

test('C4 FIXED IN THE LOCKFILE needs npm\'s registry and an integrity hash, not only a SAFE scan; a failed npm is NOT FIXED', async () => {
  for (const [opts, why] of [[{ resolved: (v) => `https://evil.example/vite-${v}.tgz` }, 'another registry'], [{ integrity: null }, 'no integrity'], [{ integrity: 'sha1-abc' }, 'sha1 only'], [{ version: '8.3.8' }, 'not the planned version'], [{ status: 1 }, 'npm failed']]) {
    const calls = [], x = io({ proj: project(), answers: ['vite@8.3.7'], run: npmThatWrites(calls, opts) });
    assert.equal(await fixMain([], x), 1, why);
    assert.match(text(x), /^NOT FIXED {2}vite /m, why); assert.doesNotMatch(text(x), /FIXED IN THE LOCKFILE/, why);
  }
});

test('C5 npm is never one from inside a node_modules folder or the project; an npm older than 8 is not run', async () => {
  assert.equal(cleanPath(`/a/node_modules/.bin:/usr/bin:relative/bin:/b`), '/usr/bin:/b');
  const proj = project(), inside = join(proj, 'node_modules', '.bin'); mkdirSync(inside, { recursive: true });
  const x = io({ proj, answers: ['vite@8.3.7'], npm: { pathDir: inside } });
  assert.equal(await fixMain([], x), 1); assert.match(text(x), /not run: no npm on PATH/);
  const old = npmInstall('6.14.18');
  assert.match(npmFor(proj, old.pathDir).why, /npm 6\.14\.18 is older than 8/);
  assert.equal(npmFor(proj, npmInstall().pathDir).version, '10.9.0', 'the control: npm 10 is used');
  const env = managerEnv({ PATH: '/x/node_modules/.bin:/usr/bin', HOME: '/h', NODE_OPTIONS: '-r x', npm_config_registry: 'r', HTTPS_PROXY: 'p' });
  assert.deepEqual(env, { HOME: '/h', HTTPS_PROXY: 'p', PATH: '/usr/bin' });
});

test('C6 --json prints the plan and runs nothing; nothing to fix is exit 0; a wrong option or a non-lockfile incident is exit 2', async () => {
  const x = io({ proj: project() });
  assert.equal(await fixMain(['--json'], x), 1);
  const j = JSON.parse(text(x));
  assert.deepEqual(j.plan.map((p) => [p.status, p.name, p.target]), [['run', 'vite', '8.3.7']]);
  const clean = io({ proj: project('8.3.7') });
  assert.equal(await fixMain([], clean), 0); assert.match(text(clean), /Nothing to fix/);
  assert.equal(await fixMain(['--yes'], io({ proj: project() })), 2);
  assert.equal(await fixMain(['--incident', 'purevpn-mac-2026-12'], io({ proj: project() })), 2);
  assert.equal(await fixMain(['--paths'], io({ proj: project() })), 2);
});

test('C7 the command line: `fix --help`, a plan from a pipe (nothing run, exit 1), and `fix` anywhere but first is still a wrong option', () => {
  const { NODE_OPTIONS, ...rest } = process.env;
  const run = (args, env = {}) => spawnSync(process.execPath, ['--require', join(ROOT, 'test', 'support', 'hide-machine-places.cjs'), BIN, ...args], { encoding: 'utf8', env: { ...rest, HOME: fresh('h'), PATH: fresh('p'), WARDLATCH_TEST_OWN_DIR: dir, ...env } });
  const h = run(['fix', '--help']); assert.equal(h.status, 0); assert.match(h.stdout, /there is no option that answers for you/);
  const p = run(['fix', '--paths', project()]); assert.equal(p.status, 1, p.stdout + p.stderr);
  assert.match(p.stdout, /TO RUN {3}vite 8\.3\.6 → 8\.3\.7/); assert.match(p.stdout, /Nothing was run/);
  const w = run(['--json', 'fix']); assert.equal(w.status, 2); assert.match(w.stderr, /unknown option "fix"/);
  // the scan's own help still says the scan changes nothing, and now names the separate command
  const s = run(['--help']); assert.equal(s.status, 0); assert.match(s.stdout, /wardlatch@latest fix/);
});

test('C8 round two of the review (14 Dec 2026): each case prints instead of running, and its control runs', async () => {
  const plan = async (proj, extra = {}) => { const x = io({ proj, ...extra }); await fixMain(['--json'], x); return JSON.parse(text(x)).plan[0]; };
  assert.equal((await plan(project())).status, 'run', 'the control');
  // a lockfile entry from another host: npm would fetch it as written
  const foreign = project(); const f = join(foreign, 'package-lock.json'), lock = JSON.parse(readFileSync(f, 'utf8'));
  lock.packages['node_modules/left-pad'] = { version: '1.3.0', resolved: 'https://evil.example/lp.tgz', integrity: 'sha512-theirs' }; writeFileSync(f, JSON.stringify(lock));
  assert.match((await plan(foreign)).why, /not from https:\/\/registry\.npmjs\.org\/ with a sha512 integrity hash \(left-pad: https:\/\/evil\.example\/lp\.tgz\)/);
  // a spec npm would rewrite, and a peer dependency
  for (const spec of ['*', '>=8', '8.3.x', 'latest']) assert.equal((await plan(project('8.3.6', { spec }))).status, 'print', spec);
  assert.equal((await plan(project('8.3.6', { spec: '^8.3.6' }))).status, 'run', 'a caret spec runs');
  const peer = project(); const pj = join(peer, 'package.json'), pkg = JSON.parse(readFileSync(pj, 'utf8')); pkg.peerDependencies = { vite: '>=8' }; writeFileSync(pj, JSON.stringify(pkg));
  assert.match((await plan(peer)).why, /also a peer dependency/);
  // both lockfiles in one folder
  const both = project(); writeFileSync(join(both, 'npm-shrinkwrap.json'), readFileSync(join(both, 'package-lock.json')));
  assert.ok((await plan(both)).why.includes('both npm-shrinkwrap.json and package-lock.json'));
  // HOME inside the project: its .npmrc would be the project's
  const homed = project(); assert.match((await plan(homed, { env: { HOME: join(homed, '.home') } })).why, /home folder is inside this project/);
  // an npm or node on PATH from inside a folder being fixed (direnv's PATH_add tools), compared by real path
  const repo = fresh('repo'), app = join(repo, 'app'); mkdirSync(app); const tools = npmInstall();
  assert.match(npmFor(app, tools.pathDir, [tools.pathDir.replace(/\/bin$/, '')]).why, /inside the project or a folder being fixed/);
  assert.equal(npmFor(app, tools.pathDir, [repo]).version, '10.9.0', 'the control: outside every folder given');
  // --incident narrows the plan, not the scans: a finding already there before is not reported as brought in
  const x = io({ proj: project(), answers: ['vite@8.3.7'], run: npmThatWrites([]) });
  assert.equal(await fixMain(['--incident', 'vite-2026-12'], x), 0, text(x)); assert.doesNotMatch(text(x), /^NEW /m);
  // a wrong source written by npm for another entry is not FIXED, even with vite's own entry right
  const sneaky = (calls) => (node, args, opts) => { const s = npmThatWrites(calls)(node, args, opts); const lf = join(opts.cwd, 'package-lock.json'), l = JSON.parse(readFileSync(lf, 'utf8')); l.packages['node_modules/esbuild'] = { version: '0.25.0', resolved: 'https://evil.example/e.tgz', integrity: 'sha512-y' }; writeFileSync(lf, JSON.stringify(l)); return s; };
  const y = io({ proj: project(), answers: ['vite@8.3.7'], run: sneaky([]) });
  assert.equal(await fixMain([], y), 1); assert.match(text(y), /^NOT FIXED {2}vite /m);
});

test('C9 lib/run.mjs: npm gets exactly the environment fix hands it, the scan the person\'s own; only npm shares the terminal', () => {
  const env = { PATH: '/usr/bin', HOME: '/h', NODE_OPTIONS: '-r x', npm_config_registry: 'r' };
  assert.deepEqual(envFor('fix', { PATH: '/usr/bin', HOME: '/h' }, env), { PATH: '/usr/bin', HOME: '/h' });
  assert.deepEqual(envFor('self', {}, env), env);
  assert.equal(envFor('version', {}, env).NODE_OPTIONS, undefined, 'the control: other purposes still drop it');
  assert.throws(() => runSync(process.execPath, ['-e', '0'], { purpose: 'version', terminal: true, timeout: 5000 }), /only npm/);
  // the tests run without a controlling terminal: none is opened, and fix reads that as a no
  if (!process.stdin.isTTY) assert.equal(openTerminal(), null);
});
