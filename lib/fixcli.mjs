// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// `wardlatch fix` (docs/FIX.md): the command. It asks the scan (this same Wardlatch, --json, a child process) what is
// EXPOSED in lockfiles, prints the whole plan (lib/fix.mjs), runs a command only when it is typed back at the terminal,
// and scans again: a finding is reported as fixed in the lockfile only when the new scan reads it SAFE there.
import { ReadStream } from 'node:tty';
import { createInterface } from 'node:readline/promises';
import { isAbsolute, resolve, dirname, join, basename, sep, delimiter } from 'node:path';
import { homedir } from 'node:os';
import { planFixes, REGISTRY, npmCopies } from './fix.mjs';
import { readText, pathState, ownerOf, realPath, openTerminal, closeTerminal } from './files.mjs';
import { runSync } from './run.mjs';
import { escapeHidden as clean } from './escape.mjs';

const SCAN_TIMEOUT = 15 * 60 * 1000;
const NPM_TIMEOUT = 10 * 60 * 1000;
// set by CI systems and by coding agents (Claude Code, Gemini CLI, Codex): with one present nothing is run, the plan
// is printed. A terminal is not a person; this does not prove one is there, it keeps the known automatic callers out.
export const AUTOMATION = ['CI', 'GITHUB_ACTIONS', 'GITLAB_CI', 'BUILDKITE', 'JENKINS_URL', 'TF_BUILD', 'TEAMCITY_VERSION', 'CODEBUILD_BUILD_ID', 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'GEMINI_CLI', 'CODEX_SANDBOX', 'CODEX_SANDBOX_NETWORK_DISABLED'];
const HELP = `wardlatch fix: update an npm lockfile the scan reads EXPOSED, one confirmed command at a time

  npx wardlatch@latest fix                 this folder (and the folders under it)
  npx wardlatch@latest fix --paths <dir>   that folder instead (repeatable)
  npx wardlatch@latest fix --incident <id> only that lockfile incident (repeatable)
  npx wardlatch@latest fix --json          print the plan as JSON and run nothing

It prints the whole plan first. A command runs only when you type back what it installs (vite@8.3.7) at this
terminal; there is no option that answers for you, and nothing runs under CI or a coding agent.
It runs only: npm install <package>@<fixed version> --ignore-scripts --registry=${REGISTRY}, for a package installed
once at the top of a project, as a direct dependency, with no .npmrc in the project. Everything else is printed for you.
Afterwards it scans again. "Fixed in the lockfile" is all it can say: restart dev servers, and follow each incident's
advice (rotating keys, for Vite), because an update does not undo what happened while the hole was open.
Exit code: 0 nothing left EXPOSED · 1 something is still EXPOSED · 2 something could not be planned or tested.`;

/** The environment npm gets: the person's PATH (absolute entries outside any node_modules), home, user, locale, temp
 *  folder and proxies. Not NODE_OPTIONS (it can load code into npm) and no npm_* variable (npx sets them for its own
 *  run, and whoever started Wardlatch could set registry or git through them). */
export function managerEnv(env = process.env) {
  // the CA settings are the person's own (a company proxy's root): npm needs them as their other programs do
  const keep = ['HOME', 'USER', 'LOGNAME', 'TMPDIR', 'LANG', 'LC_ALL', 'TERM', 'NODE_EXTRA_CA_CERTS', 'NODE_USE_SYSTEM_CA', 'SSL_CERT_FILE', 'SSL_CERT_DIR', ...['HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY'].flatMap((k) => [k, k.toLowerCase()])];
  const out = {};
  for (const k of keep) if (env[k] !== undefined) out[k] = env[k];
  out.PATH = cleanPath(env.PATH ?? '');
  return out;
}
export const cleanPath = (p) => p.split(delimiter).filter((d) => isAbsolute(d) && !d.split(sep).includes('node_modules')).join(delimiter);

const realOr = (p) => realPath(p) ?? resolve(p);
const within = (p, roots) => roots.some((r) => p === r || p.startsWith(r.endsWith(sep) ? r : r + sep));

/** npm and node as Wardlatch runs them: npm's own npm-cli.js and a node program, each the first on the cleaned PATH,
 *  each outside every folder given (the project, and the folders the scan was pointed at, compared by real path: a
 *  direnv PATH_add of the repository's tools folder is the repository choosing its own updater), npm at 8 or later.
 *  → { cli, node, version } or { why }. */
export function npmFor(dir, pathEnv = process.env.PATH ?? '', roots = []) {
  const keep = [realOr(dir), ...roots.map(realOr)];
  const first = (name) => {
    for (const d of cleanPath(pathEnv).split(delimiter).filter(Boolean)) {
      const p = join(d, name);
      if (pathState(p) !== 'file') continue;
      const real = realPath(p); if (!real) continue;
      if (within(realOr(d), keep) || within(real, keep)) return { why: `the ${name} on PATH (${p}) is inside the project or a folder being fixed` };
      return { path: p, real };
    }
    return { why: `no ${name} on PATH` };
  };
  const npm = first('npm'); if (npm.why) return npm;
  if (basename(npm.real) !== 'npm-cli.js') return { why: `the npm on PATH (${npm.path}) is not npm's own npm-cli.js (${npm.real})` };
  let version = null; try { version = JSON.parse(readText(join(dirname(dirname(npm.real)), 'package.json'), 1024 * 1024)).version; } catch { version = null; }
  if (!(parseInt(version, 10) >= 8)) return { why: `npm ${version ?? '(version unreadable)'} is older than 8` };
  const node = first('node'); if (node.why) return node;
  return { cli: npm.real, node: node.real, version };
}

const ownedDir = (dir) => pathState(dir) === 'dir' && (typeof process.getuid !== 'function' || ownerOf(dir) === process.getuid());
const readJson = (f) => { try { return JSON.parse(readText(f, 64 * 1024 * 1024)); } catch { return null; } };

/** → exit code. io: { bin, incidents, version, cwd, env, out(text, err), ask(question) → Promise<string|null>,
 *  interactive, scan(args) → parsed --json | null, run(node, args, opts) → status }. realIo() below is the real one. */
export async function fixMain(args, io) {
  const out = io.out;
  if (args.includes('-h') || args.includes('--help')) { out(HELP); return 0; }
  const paths = [], ids = []; let json = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') { json = true; continue; }
    if (a === '--paths' || a === '--incident') {
      const v = args[i + 1];
      if (v === undefined || v === '' || v.startsWith('-')) { out(`${a} needs a value (try fix --help)`, true); return 2; }
      (a === '--paths' ? paths : ids).push(v); i++; continue;
    }
    out(`unknown option "${clean(a)}" for fix (try fix --help)`, true); return 2;
  }
  if (typeof process.getuid === 'function' && process.getuid() === 0) { out('wardlatch fix does not run as root: an update would leave files owned by root in the project. Run it as yourself.', true); return 2; }
  const lockIds = io.incidents.filter((i) => i.type === 'lockfiles').map((i) => i.id);
  const bad = ids.find((id) => !lockIds.includes(id));
  if (bad !== undefined) { out(`"${clean(bad)}" is not a lockfile incident: wardlatch fix updates lockfiles only (try --list)`, true); return 2; }
  // one folder the person names (or the one they are in), never the scan's default walk of every project folder
  const roots = paths.length ? paths.map((p) => resolve(io.cwd, p.replace(/^~(?=$|\/)/, io.env.HOME ?? '~'))) : [io.cwd];
  const pathArgs = roots.flatMap((p) => ['--paths', p]);
  // both scans read every lockfile incident (so the second can tell what an update brought in); --incident narrows the plan
  const first = io.scan([...pathArgs, ...lockIds.flatMap((id) => ['--incident', id])]);
  if (!first) { out('the scan could not be run or read, so there is nothing to plan from', true); return 2; }
  const home = io.env.HOME ? resolve(io.env.HOME) : homedir();
  const plan = planFixes(first.results.filter((r) => !ids.length || ids.includes(r.incident)), io.incidents, { read: (f) => readText(f, 64 * 1024 * 1024), exists: (f) => pathState(f) !== 'gone', home });
  const unknownFirst = first.results.filter((r) => r.status === 'UNKNOWN');
  if (json) { out(JSON.stringify({ tool: 'wardlatch fix', version: io.version, plan, couldNotTest: unknownFirst.map((r) => ({ what: r.what, file: r.file, reason: r.reason })) }, null, 1)); return plan.length ? 1 : unknownFirst.length ? 2 : 0; }
  out(`wardlatch fix ${io.version}`);
  if (!plan.length) { out(unknownFirst.length ? `Nothing EXPOSED, but ${unknownFirst.length} could not be tested: run the scan to see them.` : 'Nothing to fix: no lockfile check reads EXPOSED here.'); return unknownFirst.length ? 2 : 0; }
  for (const p of plan) {
    out('');
    out(`${p.status === 'run' ? 'TO RUN ' : 'BY HAND'}  ${clean(p.name ?? '')} ${clean(p.versions.join(', '))}${p.target ? ` → ${clean(p.target)}` : ''}  "${clean(p.file ?? '')}"`);
    out(`         for: ${clean(p.incidents.join(', '))}`);
    if (p.why) out(`         not run: ${clean(p.why)}`);
    if (p.command) out(`         $ npm ${clean(p.command.join(' '))}`);
    if (p.status === 'print') for (const f of p.fix) out(`         fix: ${clean(f)}`);
  }
  const runnable = plan.filter((p) => p.status === 'run');
  const auto = AUTOMATION.filter((k) => io.env[k]);
  const done = [];
  if (runnable.length && auto.length) out(`\nNothing was run: ${auto.join(', ')} ${auto.length === 1 ? 'is' : 'are'} set, so this looks like CI or a coding agent. A person runs wardlatch fix, or runs the commands above.`);
  else if (runnable.length && io.platform === 'win32') out('\nNothing was run: on Windows wardlatch fix prints the plan only. Run the commands above yourself.');
  else if (runnable.length && !io.interactive) out('\nNothing was run: this is not an interactive terminal. Run wardlatch fix in one, or run the commands above yourself.');
  else {
    for (const p of runnable) {
      if (!ownedDir(p.dir)) { out(`\nnot run: "${clean(p.dir)}" is not a folder you own`); continue; }
      const npm = npmFor(p.dir, io.env.PATH ?? '', roots);
      if (!npm.cli) { out(`\nnot run: ${clean(npm.why)}`); continue; }
      const token = `${p.name}@${p.target}`;
      out(`\nIn "${clean(p.dir)}", with npm ${clean(npm.version)} (${clean(npm.cli)}):\n  $ npm ${clean(p.command.join(' '))}`);
      const said = await io.ask(`Type ${token} to run it, anything else to skip: `);
      if (said === null) { out('  input ended: nothing more is run'); break; }
      if (String(said).trim() !== token) { out('  skipped'); continue; }
      const beforeLock = readJson(p.file);
      const status = io.run(npm.node, [npm.cli, ...p.command], { cwd: p.dir, env: managerEnv(io.env) });
      const afterLock = readJson(p.file);
      done.push({ p, status, beforeLock, afterLock });
      out(status === 0 ? '  npm exited 0' : `  npm exited ${status}`);
    }
  }
  // the new scan reads every lockfile incident: an update fetches new code, and what it brought in is reported too
  const after = done.length ? io.scan([...pathArgs, ...lockIds.flatMap((id) => ['--incident', id])]) : first;
  if (!after) { out('\nThe new scan could not be run or read: nothing is reported as fixed.', true); return 2; }
  out('');
  let exposed = 0;
  for (const p of plan) {
    const d = done.find((x) => x.p === p);
    const rows = after.results.filter((r) => r.file === p.file && r.name === p.name);
    // a row for this lockfile that could not be read (no name) counts against it too
    const still = [...rows.filter((r) => r.status !== 'SAFE'), ...after.results.filter((r) => r.file === p.file && !r.name && r.status !== 'SAFE')];
    // what npm wrote: the one copy at the planned version, from npm's own registry, with an integrity hash
    const copy = d?.afterLock ? npmCopies(d.afterLock, p.name) : [];
    const pinned = copy.length === 1 && copy[0].version === p.target && String(copy[0].resolved ?? '').startsWith(REGISTRY) && /^sha512-/.test(String(copy[0].integrity ?? ''));
    // and every entry npm changed came from npm's registry with a sha512 hash
    const changedOk = !d?.afterLock || Object.entries(d.afterLock.packages ?? {}).filter(([k, e]) => k && !e?.link && !e?.inBundle && (d.beforeLock?.packages?.[k]?.version !== e?.version || d.beforeLock?.packages?.[k]?.resolved !== e?.resolved)).every(([, e]) => String(e?.resolved ?? '').startsWith(REGISTRY) && /^sha512-/.test(String(e?.integrity ?? '')));
    const ok = d && d.status === 0 && rows.length > 0 && !still.length && pinned && changedOk;
    if (!ok) exposed++;
    out(ok ? `FIXED IN THE LOCKFILE  ${clean(p.name)} ${clean(p.target)}  "${clean(p.file)}"  (the new scan reads it SAFE; from ${REGISTRY}, with an integrity hash)`
      : `NOT FIXED  ${clean(p.name ?? p.incidents.join(', '))}  "${clean(p.file ?? '')}"${still.length ? `  (the new scan: ${clean(still.map((r) => `${r.status} ${r.what}`).join('; '))})` : d && !pinned ? '  (the lockfile does not pin the planned version from npm\'s registry with an integrity hash)' : ''}`);
    if (d?.beforeLock && d.afterLock) {
      const was = d.beforeLock.packages ?? {}, now = d.afterLock.packages ?? {};
      const changed = Object.keys(now).filter((k) => k && was[k]?.version !== now[k]?.version);
      const gone = Object.keys(was).filter((k) => k && !(k in now));
      out(`         changed in the lockfile: ${changed.length} entr${changed.length === 1 ? 'y' : 'ies'}${gone.length ? `, ${gone.length} removed` : ''}${changed.length ? ` (${clean(changed.slice(0, 12).map((k) => `${k.replace(/^.*node_modules\//, '')} ${was[k]?.version ?? 'new'} → ${now[k]?.version}`).join(', '))}${changed.length > 12 ? ', …' : ''})` : ''}`);
      const scripts = changed.filter((k) => now[k]?.hasInstallScript).map((k) => k.replace(/^.*node_modules\//, ''));
      if (scripts.length) out(`         install scripts were not run (--ignore-scripts) for: ${clean(scripts.join(', '))}. If the project needs them: npm rebuild ${clean(scripts.join(' '))}`);
    }
  }
  const before = new Set(first.results.map((r) => `${r.incident}\0${r.file}\0${r.name}\0${r.version}\0${r.status}`));
  const brought = done.length ? after.results.filter((r) => r.status !== 'SAFE' && !before.has(`${r.incident}\0${r.file}\0${r.name}\0${r.version}\0${r.status}`) && !plan.some((p) => p.file === r.file && p.name === r.name)) : [];
  for (const r of brought) { if (r.status === 'EXPOSED') exposed++; out(`NEW ${r.status}  ${clean(r.what ?? '')}  "${clean(r.file ?? '')}"  (${clean(r.incident)}, after the update: ${clean(r.reason ?? '')})`); }
  if (done.length) {
    out('\nWhat this does not change: a dev server or app started before the update still runs the old code until it is restarted;');
    out('copies elsewhere (global installs, npx\'s cache, containers, other projects) are not touched; and an update does not undo');
    out('what may have happened while the hole was open. Follow each incident\'s own advice: for Vite, if a dev server was ever');
    out('reachable from a network, treat that machine as compromised and rotate the keys and tokens it could read.');
  }
  const unknownAfter = after.results.filter((r) => r.status === 'UNKNOWN');
  return exposed ? 1 : unknownAfter.length ? 2 : 0;
}

/** The real terminal. The question is read from /dev/tty, not from stdin, so piped input never answers it. */
export function realIo({ bin, incidents, version }) {
  // one reader of the controlling terminal for every question, opened when first asked; any failure to open it is a no
  let tty = null, ttyFd = null, ended = false;
  const openTty = () => { if (tty || ended) return tty; ttyFd = openTerminal(); if (ttyFd === null) { ended = true; return null; } try { tty = new ReadStream(ttyFd); tty.on('error', () => { ended = true; }); return tty; } catch { ended = true; return null; } };
  return {
    bin, incidents, version, interactive: Boolean(process.stdout.isTTY), platform: process.platform, cwd: process.cwd(), env: process.env,
    out: (t, err = false) => (err ? process.stderr : process.stdout).write(`${t}\n`),
    ask: async (q) => {
      const input = openTty(); if (!input) return null;
      const rl = createInterface({ input, output: process.stdout, terminal: false });
      // end of input (Ctrl+D) or a closed terminal is a no, to this command and every one after it
      try { return await new Promise((done, fail) => { rl.once('close', () => fail(new Error('closed'))); rl.question(q).then(done, fail); }); } catch { ended = true; return null; } finally { rl.removeAllListeners('close'); rl.close(); input.pause(); }
    },
    done: () => { try { tty?.destroy(); } catch { /* closing */ } if (ttyFd !== null) closeTerminal(ttyFd); },
    scan: (a) => {
      // the scan exits 1 or 2 on a finding: its --json is still the answer (execFileSync gives it on the error)
      let stdout; try { stdout = runSync(process.execPath, [bin, '--json', '--no-containers', ...a], { purpose: 'self', maxBuffer: 256 * 1024 * 1024, timeout: SCAN_TIMEOUT }); } catch (e) { stdout = e?.stdout; }
      try { const j = JSON.parse(String(stdout ?? '')); return Array.isArray(j.results) ? j : null; } catch { return null; }
    },
    // npm runs from / (as every program Wardlatch starts does) and acts on the project through --prefix (measured:
    // docs/FIX.md); it shares the person's terminal. Its exit status, or 1 when it could not be started or timed out.
    run: (node, a, { env }) => { try { runSync(node, a, { purpose: 'fix', env, terminal: true, timeout: NPM_TIMEOUT }); return 0; } catch (e) { return typeof e?.status === 'number' && e.status !== 0 ? e.status : 1; } },
  };
}
