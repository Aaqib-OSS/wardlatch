// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// `wardlatch fix` (docs/FIX.md): the plan. Pure functions from the scan's own --json results and the incident files
// to the commands that would fix them; nothing here runs or writes anything, and it reads only through `read`.
// The scan never imports this file.
import { basename, dirname, join, sep } from 'node:path';
import { cmp } from './binaries.mjs';

const PLAIN = /^\d+\.\d+\.\d+$/;
export const REGISTRY = 'https://registry.npmjs.org/';

/** Every lockfile incident's version rule for `name`, with its incident id. Malicious-package lists are not version
 *  rules (maliciousFor below reads them). */
export function rulesFor(name, incidents) {
  const out = [];
  for (const i of incidents) {
    if (i.type !== 'lockfiles' || !i.lockfiles?.packages || i.lockfiles.malicious) continue;
    for (const p of i.lockfiles.packages) if (p.name === name && Array.isArray(p.ranges)) out.push({ id: i.id, rule: p });
  }
  return out;
}

/** The ids of malicious-package lists that name `name` in every release or at `version`. */
export function maliciousFor(name, version, incidents) {
  return incidents.filter((i) => i.type === 'lockfiles' && i.lockfiles?.malicious).filter((i) => i.lockfiles.packages.some((p) => p.name === name && (p.versions == null || p.versions.includes(String(version))))).map((i) => i.id);
}

/** The affected range of `rule` that holds `version`, or null (the same test lib/lockfiles.mjs judgePinned makes). */
export function rangeHolding(version, rule) {
  for (const r of rule.ranges) {
    const upTo = r.lastAffected !== undefined ? cmp(version, r.lastAffected) <= 0 : r.fixed == null ? true : cmp(version, r.fixed) < 0;
    if (cmp(version, r.introduced) >= 0 && upTo) return r;
  }
  return null;
}

/** The release line: the major version, or major.minor below 1.0.0 (where npm treats a minor as breaking). */
export const lineOf = (v) => { const [a, b] = String(v).split('.'); return a === '0' ? `0.${b}` : a; };

/**
 * The version to move `name` to from `version`: stepping to each holding range's fix (or its `install`, when the fix
 * was never published to npm, Vite 8.2.5) until no lockfile incident's range holds it. react-server-dom-webpack 19.1.1:
 * React2Shell's range says 19.1.2, which react-rsc-2026-11's still holds, so 19.1.10. The target must be one Wardlatch
 * itself judges SAFE: in no range, on no malicious list, and on the same release line (a new major is a decision about
 * the project, not a security update). → { target, because } or { why }.
 */
export function targetFor(name, version, incidents) {
  if (!PLAIN.test(String(version))) return { why: `${name} ${version} is not a plain release, so no fixed version can be chosen for it` };
  const rules = rulesFor(name, incidents);
  let v = String(version); const because = new Set();
  for (let step = 0; step < 50; step++) {
    const hit = rules.map(({ id, rule }) => ({ id, r: rangeHolding(v, rule) })).filter((x) => x.r);
    if (!hit.length) break;
    let next = null;
    for (const { id, r } of hit) {
      because.add(id);
      if (r.fixed == null || r.noFixedRelease) return { why: `${name} ${v} is in a range ${id} names no fixed release for` };
      const to = r.install ?? r.fixed;
      if (!next || cmp(to, next) > 0) next = to;
    }
    if (cmp(next, v) <= 0) return { why: `${name}: the fixed versions named do not move past ${v}` };
    v = next;
  }
  if (v === String(version)) return { why: `${name} ${version} is in no affected range this fix knows` };
  if (rangeHoldingAny(name, v, rules)) return { why: `${name}: no fixed version was settled on` };
  const mal = maliciousFor(name, v, incidents);
  if (mal.length) return { why: `${name} ${v} is on a malicious-package list (${mal.join(', ')})` };
  if (lineOf(v) !== lineOf(version)) return { target: v, because: [...because], newLine: true, why: `the fix for ${name} ${version} is ${v}, a new release line: that is an upgrade to decide on and test, not a security update to run unseen` };
  return { target: v, because: [...because] };
}
const rangeHoldingAny = (name, v, rules) => rules.some(({ rule }) => rangeHolding(v, rule));

/** Where an npm lockfile says `name` is a direct dependency: [{ workspace: '' | path, spec, dev }]. */
export function npmDirect(lock, name) {
  const out = [];
  for (const [key, e] of Object.entries(lock?.packages ?? {})) {
    if (key !== '' && (key.startsWith('node_modules/') || key.includes('/node_modules/'))) continue;
    for (const [field, dev] of [['dependencies', false], ['devDependencies', true], ['optionalDependencies', false]]) {
      const spec = e?.[field]?.[name];
      if (typeof spec === 'string') out.push({ workspace: key, spec, dev });
    }
  }
  return out;
}

/** Every copy of `name` an npm lockfile installs: [{ key, version }] (a package can be in it at several places). */
export function npmCopies(lock, name) {
  return Object.entries(lock?.packages ?? {}).filter(([k]) => k === `node_modules/${name}` || k.endsWith(`/node_modules/${name}`)).map(([key, e]) => ({ key, version: e?.version, resolved: e?.resolved, integrity: e?.integrity }));
}

/** The .npmrc files npm would read for a project in `dir`, from `dir` up to (not including) `home`: a project's
 *  .npmrc can choose the registry, the git program and the shell npm uses, so with one present nothing is run. */
export function npmrcsAbove(dir, home, exists) {
  // a project under the home folder: its own folder and each parent below home (the person's own ~/.npmrc is theirs);
  // anywhere else (/srv, /tmp, another disk): every folder up to the root, the project's own first
  const underHome = Boolean(home) && dir.startsWith(home + sep);
  const found = []; let d = dir;
  for (let i = 0; i < 256; i++) {
    if (underHome && d === home) break;
    if (exists(join(d, '.npmrc'))) found.push(join(d, '.npmrc'));
    const up = dirname(d); if (up === d) break; d = up;
  }
  return found;
}

const KINDS = { 'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm', 'yarn.lock': 'yarn', 'pnpm-lock.yaml': 'pnpm' };

/**
 * The plan: one item per lockfile and package the scan reads EXPOSED. results: the scan's --json results.
 * fs: { read(path) → text | null, exists(path), home }. → [{ file, dir, name, versions, incidents, status: 'run' |
 * 'print', command?, target?, why?, fix }]. 'run' only when every condition in docs/FIX.md holds; anything else is
 * printed for the person, with the reason it is not run.
 */
export function planFixes(results, incidents, fs) {
  const groups = new Map();
  for (const r of results) {
    if (r.status !== 'EXPOSED') continue;
    const key = r.kind === 'lockfile' && r.file && r.name ? `${r.file}\0${r.name}` : `other\0${r.incident}\0${r.file ?? r.path ?? r.what}`;
    const g = groups.get(key) ?? { file: r.file ?? r.path ?? null, name: r.name ?? null, kind: r.kind, versions: new Set(), incidents: new Set(), fixes: new Set() };
    if (r.version) g.versions.add(r.version); g.incidents.add(r.incident); if (r.fix) g.fixes.add(r.fix);
    groups.set(key, g);
  }
  const plan = [];
  for (const g of groups.values()) {
    const base = { file: g.file, dir: g.file ? dirname(g.file) : null, name: g.name, versions: [...g.versions], incidents: [...g.incidents], fix: [...g.fixes] };
    const print = (why, extra = {}) => plan.push({ ...base, status: 'print', why, ...extra });
    const lockKind = g.kind === 'lockfile' && g.file ? KINDS[basename(g.file)] : undefined;
    if (base.incidents.some((id) => incidents.find((i) => i.id === id)?.lockfiles?.malicious)) { print('a package listed as malicious is removed, not updated: that is the project\'s decision'); continue; }
    if (!lockKind) { print(g.kind === 'lockfile' ? 'this kind of lockfile is not updated by wardlatch fix' : 'not a lockfile finding: wardlatch fix updates npm lockfiles only'); continue; }
    if (base.versions.length !== 1) { print(`${g.name} is in this lockfile at ${base.versions.length} versions (${base.versions.join(', ')}); each copy is a separate decision`); continue; }
    const t = targetFor(g.name, base.versions[0], incidents);
    if (!t.target || t.newLine) { print(t.why, t.target ? { target: t.target } : {}); continue; }
    const at = { target: t.target };
    if (lockKind !== 'npm') { print(`${lockKind} lockfiles are not updated by wardlatch fix: update ${g.name} to ${t.target} with ${lockKind} in ${base.dir}, then run wardlatch again`, at); continue; }
    let lock = null, pkg = null;
    try { lock = JSON.parse(fs.read(g.file) ?? 'null'); } catch { lock = null; }
    try { pkg = JSON.parse(fs.read(join(base.dir, 'package.json')) ?? 'null'); } catch { pkg = null; }
    if (!lock || typeof lock !== 'object' || !lock.packages) { print('the lockfile could not be read as an npm lockfile of version 2 or 3', at); continue; }
    if (!(lock.lockfileVersion >= 2)) { print(`lockfileVersion ${lock.lockfileVersion ?? 'unknown'}: npm would rewrite the whole file`, at); continue; }
    if (!pkg || typeof pkg !== 'object') { print('there is no package.json beside the lockfile, so npm would act on another folder', at); continue; }
    if (fs.exists(join(base.dir, 'npm-shrinkwrap.json')) && fs.exists(join(base.dir, 'package-lock.json'))) { print('this folder has both npm-shrinkwrap.json and package-lock.json: npm writes only the shrinkwrap', at); continue; }
    if (fs.home && (fs.home === base.dir || fs.home.startsWith(base.dir + sep))) { print('the home folder is inside this project, so npm would read an .npmrc the project holds', at); continue; }
    // npm installs every entry from where the lockfile says it came from (its "resolved"): one from another host, a git
    // repository or a file would be fetched as part of this update. Only a tree from npm's registry, each with a sha512
    // integrity hash, is updated by this command.
    const foreign = Object.entries(lock.packages).filter(([k, e]) => k && !e?.link && !e?.inBundle && !(String(e?.resolved ?? '').startsWith(REGISTRY) && /^sha512-/.test(String(e?.integrity ?? ''))));
    if (foreign.length) { print(`${foreign.length} entr${foreign.length === 1 ? 'y' : 'ies'} in the lockfile ${foreign.length === 1 ? 'is' : 'are'} not from ${REGISTRY} with a sha512 integrity hash (${foreign.slice(0, 3).map(([k, e]) => `${k.replace(/^.*node_modules\//, '')}: ${e?.resolved ?? 'no source'}`).join('; ')}), and npm would fetch ${foreign.length === 1 ? 'it' : 'them'} as written`, at); continue; }
    const copies = npmCopies(lock, g.name);
    if (copies.length !== 1 || copies[0].key !== `node_modules/${g.name}`) { print(`${g.name} is installed at ${copies.length === 1 ? copies[0].key : `${copies.length} places`}, not once at the top: update what depends on it, or add an "overrides" entry, and test`, at); continue; }
    const direct = npmDirect(lock, g.name);
    if (direct.length !== 1 || direct[0].workspace !== '') { print(direct.length ? `${g.name} is a dependency of a workspace (${direct.map((d) => d.workspace || 'the root').join(', ')}): update it there` : `${g.name} is not a direct dependency: update what depends on it, or add an "overrides" entry for ${g.name}@${t.target}, and test`, at); continue; }
    // the spec as package.json has it (the lockfile's copy of it can be stale). npm saves "~8.3.6", "*", ">=4", "8.3.x" and
    // the like as "^8.3.7" (measured, npm 11.20.0, 14 Dec 2026): only an exact version or a caret one keeps its meaning
    const spec = pkg.devDependencies?.[g.name] ?? pkg.dependencies?.[g.name] ?? pkg.optionalDependencies?.[g.name];
    if (typeof spec !== 'string' || !/^\^?\d+\.\d+\.\d+$/.test(spec)) { print(`package.json asks for ${g.name} ${JSON.stringify(spec ?? null)}, which npm would rewrite as "^${t.target}": change it to the version you mean, at ${t.target} or later, and install`, at); continue; }
    if (pkg.peerDependencies?.[g.name] !== undefined) { print(`${g.name} is also a peer dependency ("${pkg.peerDependencies[g.name]}"): change both by hand`, at); continue; }
    direct[0].spec = spec;
    if (JSON.stringify(pkg.overrides ?? {}).includes(`"${g.name}`)) { print(`package.json has an "overrides" entry for ${g.name}: change it there`, at); continue; }
    const rcs = npmrcsAbove(base.dir, fs.home, fs.exists);
    if (rcs.length) { print(`npm would read ${rcs.join(', ')}, which can choose the registry and the programs npm runs: check it, then run the command yourself`, { ...at, command: installArgs(g.name, t.target, direct[0], base.dir) }); continue; }
    plan.push({ ...base, ...at, status: 'run', command: installArgs(g.name, t.target, direct[0], base.dir) });
  }
  return plan;
}

/** npm's arguments: the exact version, from npm's own registry, with no install scripts, in that folder only. */
export const installArgs = (name, target, d, dir) => ['install', `${name}@${target}`, '--ignore-scripts', `--registry=${REGISTRY}`, ...(PLAIN.test(d.spec) ? ['--save-exact'] : []), ...(d.dev ? ['--save-dev'] : []), '--prefix', dir];
