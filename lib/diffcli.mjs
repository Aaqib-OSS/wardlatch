// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
//
// `wardlatch snapshot` and `wardlatch diff`: differential verification.
//
// A version number cannot tell a fixed build from an unfixed one, because vendors (Apple above all) backport fixes
// without changing the version their programs report, and ship new bytes under the same version. Wardlatch's scan
// reads the bytes; this pair of commands reads them AT TWO POINTS IN TIME and reasons about the change:
//
//   snapshot  — print, to stdout, a deterministic fingerprint of the tracked system components: each program's
//               SHA-256, its reported version, and — for the programs Wardlatch checks by byte markers — the marker
//               verdict (SAFE / EXPOSED / UNKNOWN). Reads only; writes nothing (you redirect it: `… snapshot > f.json`).
//   diff      — read two snapshots and say, per component, WHAT changed and whether it matches a claimed fix:
//                 EXPOSED -> SAFE                         a fix landed (markers now present)
//                 SAFE -> EXPOSED                         a regression (the fix is gone)
//                 bytes changed, version same, EXPOSED    an INCOMPLETE patch — a silent rebuild that did not fix it
//                 bytes changed, version changed          an ordinary update (verify the new verdict)
//                 unchanged                                nothing moved
//
// Only Apple's curl has byte-marker rows here (lib/incidents/apple-curl-2026-12.json); for git the diff shows the hash and
// version, and the scan's git-2026-11 check gives its verdict. No network, no
// exploit; the same local, read-only posture as the scan. It changes nothing: snapshot prints, the shell redirects.
//
// Everything that touches the filesystem goes through lib/files.mjs and everything that runs a program through the
// modules that own that (lib/binaries.mjs over lib/run.mjs); this file imports neither node:fs nor node:child_process,
// so the architecture guards (one reader, one runner, the shipped scan writes nothing) still hold.

import { escapeHidden } from './escape.mjs';
import { platform, release } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readText, pathState, hashFile, listDir } from './files.mjs';
import { checkAppleParity } from './appleparity.mjs';
import { versionOf } from './binaries.mjs';
import { readMacosVersion, productBuild, SYSTEM_VERSION_PLIST } from './macos.mjs';

const LIB = dirname(fileURLToPath(import.meta.url));
const MAX = 512 * 1024 * 1024;
const SNAPSHOT_SCHEMA = 1;

// Programs read by byte markers resolve to real files inside the dyld shared cache; for the fingerprint we also track
// the on-disk launchers a person can hash directly, so a snapshot is meaningful on every supported OS.
const TRACKED_BINARIES = [
  { key: 'git (Command Line Tools)', path: '/Library/Developer/CommandLineTools/usr/bin/git' },
  { key: 'git (Xcode)', path: '/Applications/Xcode.app/Contents/Developer/usr/bin/git' },
  { key: 'curl', path: '/usr/bin/curl' },
  { key: 'git (/usr/bin)', path: '/usr/bin/git' },
];

export function loadIncidents(lib = LIB) {
  const dir = join(lib, 'incidents');
  return (listDir(dir).entries ?? [])
    .map((e) => e.name).filter((f) => f.endsWith('.json'))
    .map((f) => { try { return JSON.parse(readText(join(dir, f), 4 * 1024 * 1024) ?? ''); } catch { return null; } })
    .filter(Boolean);
}

function osInfo(os = platform()) {
  const o = { platform: os, release: release(), build: '', product: '' };
  if (os === 'darwin') {
    const text = readText(SYSTEM_VERSION_PLIST, 64 * 1024) ?? '';
    o.product = readMacosVersion() || '';
    o.build = productBuild(text) || '';
  }
  return o;
}

// Build a snapshot object. `now` is injected for tests (so the capture time is deterministic).
export function buildSnapshot({ lib = LIB, now = new Date(), version = '0.0.0', os = platform() } = {}) {
  const incidents = loadIncidents(lib);
  const parity = [];
  for (const inc of incidents) {
    if (!(inc.program && Array.isArray(inc.markers))) continue;
    for (const row of checkAppleParity(inc, { os })) {
      parity.push({
        incident: inc.id, cve: (row.label.match(/CVE-[\d-]+/) ?? [''])[0] || row.label,
        program: inc.program, status: row.status, severity: row.severity ?? '', title: row.title ?? '',
      });
    }
  }
  const binaries = TRACKED_BINARIES.map((b) => {
    const present = pathState(b.path) === 'file';
    return {
      key: b.key, path: b.path, exists: present,
      sha256: present ? (hashFile(b.path, 'sha256', MAX) ?? null) : null,
      version: present ? versionOf(b.path, ['--version']) : '',
    };
  });
  return {
    wardlatch_snapshot: SNAPSHOT_SCHEMA, version, capturedAt: now.toISOString(),
    os: osInfo(os), parity, binaries,
  };
}

const short = (h) => (h ? h.slice(0, 12) : '—');
const ver = (v) => (v && String(v).match(/\d+(\.\d+)+/) ? String(v).match(/\d+(\.\d+)+/)[0] : (v || '?'));

// Compare two snapshot objects. Returns { lines: [...], findings: [...] } — findings are the machine-readable verdicts.
export function diffSnapshots(before, after) {
  const lines = []; const findings = [];
  const p = (s = '') => lines.push(s);
  p(`=== Wardlatch differential verification ===`);
  p(`before: ${before.capturedAt}  (${before.os?.product ?? '?'} ${before.os?.build ?? ''})`);
  p(`after:  ${after.capturedAt}  (${after.os?.product ?? '?'} ${after.os?.build ?? ''})`);
  p('');

  const key = (r) => `${r.incident}::${r.cve}`;
  const mb = new Map((before.parity ?? []).map((r) => [key(r), r]));
  const ma = new Map((after.parity ?? []).map((r) => [key(r), r]));
  const keys = [...new Set([...mb.keys(), ...ma.keys()])].sort();
  let flips = 0;
  if (keys.length) p(`BYTE-MARKER VERDICTS`);
  for (const k of keys) {
    const b = mb.get(k), a = ma.get(k);
    const bs = b?.status ?? '—', as = a?.status ?? '—';
    let verdict = null;
    if (bs === 'EXPOSED' && as === 'SAFE') verdict = 'FIX LANDED';
    else if (bs === 'SAFE' && as === 'EXPOSED') verdict = 'REGRESSION — the fix is gone';
    else if (bs === 'UNKNOWN' || as === 'UNKNOWN') verdict = as === bs ? null : 'READABILITY CHANGED';
    else if (bs !== as) verdict = 'CHANGED';
    else if (as === 'EXPOSED') verdict = 'STILL EXPOSED';
    if (bs !== as) flips++;
    if (verdict) { findings.push({ incident: a?.incident ?? b?.incident, cve: a?.cve ?? b?.cve, before: bs, after: as, verdict }); }
    if (bs !== as || verdict) p(`  ${(a?.cve ?? b?.cve)}  ${bs} -> ${as}${verdict ? `   ** ${verdict} **` : ''}`);
  }
  if (keys.length && !flips) p(`  no change — every byte-marker verdict is the same`);
  p('');

  p(`TRACKED BINARIES`);
  const bb = new Map((before.binaries ?? []).map((x) => [x.path, x]));
  const ba = new Map((after.binaries ?? []).map((x) => [x.path, x]));
  const stillExposed = new Set((after.parity ?? []).filter((r) => r.status === 'EXPOSED').map((r) => r.program));
  for (const path of [...new Set([...bb.keys(), ...ba.keys()])]) {
    const b = bb.get(path), a = ba.get(path);
    if (!a || !a.exists) { if (b?.exists) p(`  ${path}\n      REMOVED`); continue; }
    if (!b || !b.exists) { p(`  ${path}\n      NEW on this machine (version ${ver(a.version)}, bytes ${short(a.sha256)})`); continue; }
    const bytesChanged = b.sha256 && a.sha256 && b.sha256 !== a.sha256;
    const verChanged = ver(b.version) !== ver(a.version);
    let note;
    if (!b.sha256 || !a.sha256) {   // one side was never read: nothing can be said about the bytes
      note = `COULD NOT BE COMPARED: the file could not be read ${!b.sha256 && !a.sha256 ? 'in either snapshot' : !b.sha256 ? 'before' : 'after'} (version ${ver(b.version)} -> ${ver(a.version)})`;
      findings.push({ path, version: ver(a.version), verdict: 'COULD NOT BE COMPARED' });
    } else if (!bytesChanged && verChanged) {
      note = `version ${ver(b.version)} -> ${ver(a.version)}, but this file's own bytes are the same: the code that changed is in a library it loads`;
      findings.push({ path, before: ver(b.version), after: ver(a.version), verdict: 'VERSION CHANGED, SAME BYTES' });
    } else if (!bytesChanged) note = `unchanged (version ${ver(a.version)}, bytes ${short(a.sha256)})`;
    else if (verChanged) note = `updated: version ${ver(b.version)} -> ${ver(a.version)}, bytes ${short(b.sha256)} -> ${short(a.sha256)}`;
    else {
      const exposed = [...stillExposed].some((prog) => (path.includes('git') && prog.toLowerCase().includes('git'))
        || (path.includes('curl') && prog.toLowerCase().includes('curl')));
      note = `** SILENT REBUILD — new bytes, SAME version (${ver(a.version)}) ** ${short(b.sha256)} -> ${short(a.sha256)}`
        + (exposed ? `\n      ** INCOMPLETE PATCH: a byte-marker verdict for this program is still EXPOSED after the rebuild **` : '');
      findings.push({ path, before: short(b.sha256), after: short(a.sha256), version: ver(a.version), verdict: exposed ? 'INCOMPLETE PATCH' : 'SILENT REBUILD' });
    }
    p(`  ${path}\n      ${note}`);
  }
  p('');
  const landed = findings.filter((f) => f.verdict === 'FIX LANDED').length;
  const still = findings.filter((f) => f.verdict === 'STILL EXPOSED').length;
  const blind = findings.filter((f) => f.verdict === 'COULD NOT BE COMPARED' || f.verdict === 'READABILITY CHANGED').length;
  const bad = findings.filter((f) => f.verdict === 'REGRESSION — the fix is gone' || f.verdict === 'INCOMPLETE PATCH' || f.verdict === 'SILENT REBUILD').length;
  p(`SUMMARY: ${landed} fix(es) landed · ${still} still exposed · ${bad} regression/incomplete/silent change(s) · ${blind} not compared · ${findings.length} finding(s) total`);
  return { lines, findings };
}

// CLI entry. io: { out, err, now, version } injected for tests. Writes nothing to disk — snapshot prints, you redirect.
export function diffMain(argv, io) {
  const out = io.out ?? ((s) => process.stdout.write(s + '\n'));
  const err = io.err ?? ((s) => process.stderr.write(s + '\n'));
  const sub = argv[0];
  if (sub === 'snapshot') {
    const snap = buildSnapshot({ now: io.now ?? new Date(), version: io.version ?? '0.0.0' });
    out(JSON.stringify(snap, null, 2));
    err(`# ${snap.parity.length} byte-marker verdict(s) · ${snap.binaries.filter((b) => b.exists).length}/${snap.binaries.length} tracked binaries · ${snap.os.product || snap.os.platform} ${snap.os.build}`);
    err(`# redirect this to a file: wardlatch snapshot > before.json`);
    return 0;
  }
  if (sub === 'diff') {
    const [bf, af] = argv.slice(1).filter((a) => !a.startsWith('-'));
    if (!bf || !af) { err('usage: wardlatch diff <before.json> <after.json>'); return 2; }
    for (const f of [bf, af]) if (pathState(f) !== 'file') { err(`not found: ${escapeHidden(f)}`); return 2; }
    let before, after;
    // a snapshot can come from someone else: every string in it, keys included, is escaped before it can reach a terminal
    const clean = (v) => (typeof v === 'string' ? escapeHidden(v) : Array.isArray(v) ? v.map(clean) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [escapeHidden(k), clean(x)])) : v);
    const read = (f) => clean(JSON.parse(readText(f, MAX) ?? ''));
    try { before = read(bf); after = read(af); }
    catch (e) { err(`could not read snapshots: ${escapeHidden(e.message)}`); return 2; }
    if (before.wardlatch_snapshot !== SNAPSHOT_SCHEMA || after.wardlatch_snapshot !== SNAPSHOT_SCHEMA) {
      err(`these are not wardlatch snapshots (expected wardlatch_snapshot: ${SNAPSHOT_SCHEMA})`); return 2;
    }
    const { lines, findings } = diffSnapshots(before, after);
    if (argv.includes('--json')) { out(JSON.stringify({ findings }, null, 2)); return 0; }
    for (const l of lines) out(l);
    return 0;
  }
  err(`unknown command: ${sub}. Use "wardlatch snapshot" or "wardlatch diff <before> <after>".`);
  return 2;
}
