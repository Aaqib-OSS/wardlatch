// `wardlatch snapshot` and `wardlatch diff`: differential verification.
//
// The version number alone cannot tell a fixed build from an unfixed one, because vendors (Apple above all) backport
// fixes without changing the version their programs report, and ship new bytes under the same version. Wardlatch's
// scan reads the bytes; this pair of commands reads them AT TWO POINTS IN TIME and reasons about the change:
//
//   snapshot  — capture, right now, a deterministic fingerprint of the tracked system components: each program's
//               SHA-256, its reported version, and — for the programs Wardlatch checks by byte markers — the marker
//               verdict (SAFE / EXPOSED / UNKNOWN). Written to a JSON file. Reads only; runs no incident's test host.
//   diff      — compare two snapshots and say, per component, WHAT changed and whether that matches a claimed fix:
//                 EXPOSED -> SAFE                         a fix landed (markers now present)
//                 SAFE -> EXPOSED                         a regression (the fix is gone)
//                 bytes changed, version same, EXPOSED    an INCOMPLETE patch — a silent rebuild that did not fix it
//                 bytes changed, version changed          an ordinary update (verify the new verdict)
//                 unchanged                                nothing moved
//
// This is the method behind the public findings (Apple's git shipped new bytes for 27.3 without November's fix): it
// lets anyone prove, on their own machine, whether an OS update actually closed a hole it claimed to. No network, no
// exploit; the same local, read-only posture as the scan.

import { readFileSync, writeFileSync, existsSync, createReadStream } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { platform, release } from 'node:os';
import { execFileSync } from 'node:child_process';
import { listDir } from './files.mjs';
import { checkAppleParity } from './appleparity.mjs';
import { versionOf } from './binaries.mjs';

const LIB = dirname(fileURLToPath(import.meta.url));
const MAX = 512 * 1024 * 1024;
const SNAPSHOT_SCHEMA = 1;

// Programs read by byte markers resolve to real files inside the dyld shared cache; for the fingerprint we also
// track the on-disk launchers a person can hash directly, so a snapshot is meaningful on every supported OS.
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
    .map((f) => { try { return JSON.parse(readFileSync(join(dir, f), 'utf8')); } catch { return null; } })
    .filter(Boolean);
}

function sha256(path) {
  if (!existsSync(path)) return null;
  try {
    return new Promise((res) => {
      const h = createHash('sha256'); let n = 0; const s = createReadStream(path, { highWaterMark: 1 << 20 });
      s.on('data', (b) => { n += b.length; if (n > MAX) { s.destroy(); res(null); } else h.update(b); });
      s.on('end', () => res(h.digest('hex')));
      s.on('error', () => res(null));
    });
  } catch { return null; }
}

function osInfo() {
  const o = { platform: platform(), release: release(), build: '' };
  if (o.platform === 'darwin') {
    try { o.build = execFileSync('sw_vers', ['-buildVersion'], { timeout: 4000 }).toString().trim(); } catch {}
    try { o.product = execFileSync('sw_vers', ['-productVersion'], { timeout: 4000 }).toString().trim(); } catch {}
  }
  return o;
}

// Build a snapshot object. `now` is injected for tests (so the capture time is deterministic).
export async function buildSnapshot({ lib = LIB, now = new Date(), version = '0.0.0', os = platform() } = {}) {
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
  const binaries = [];
  for (const b of TRACKED_BINARIES) {
    const present = existsSync(b.path);
    binaries.push({
      key: b.key, path: b.path, exists: present,
      sha256: present ? await sha256(b.path) : null,
      version: present ? versionOf(b.path, ['--version']) : '',
    });
  }
  return {
    wardlatch_snapshot: SNAPSHOT_SCHEMA, version, capturedAt: now.toISOString(),
    os: osInfo(), parity, binaries,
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

  // Byte-marker verdicts, keyed by incident+cve.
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
    if (verdict) { flips++; findings.push({ incident: a?.incident ?? b?.incident, cve: a?.cve ?? b?.cve, before: bs, after: as, verdict }); }
    if (bs !== as) p(`  ${(a?.cve ?? b?.cve)}  ${bs} -> ${as}${verdict ? `   ** ${verdict} **` : ''}`);
  }
  if (keys.length && !flips) p(`  no change — every byte-marker verdict is the same`);
  p('');

  // Binary fingerprints: the bytes themselves, and what the pairing of (bytes, version, verdict) means.
  p(`TRACKED BINARIES`);
  const bb = new Map((before.binaries ?? []).map((x) => [x.path, x]));
  const ba = new Map((after.binaries ?? []).map((x) => [x.path, x]));
  // relate a binary to any EXPOSED byte-marker verdict still standing after the update
  const stillExposed = new Set((after.parity ?? []).filter((r) => r.status === 'EXPOSED').map((r) => r.program));
  for (const path of [...new Set([...bb.keys(), ...ba.keys()])]) {
    const b = bb.get(path), a = ba.get(path);
    if (!a || !a.exists) { if (b?.exists) p(`  ${path}\n      REMOVED`); continue; }
    if (!b || !b.exists) { p(`  ${path}\n      NEW on this machine (version ${ver(a.version)}, bytes ${short(a.sha256)})`); continue; }
    const bytesChanged = b.sha256 && a.sha256 && b.sha256 !== a.sha256;
    const verChanged = ver(b.version) !== ver(a.version);
    let note;
    if (!bytesChanged) note = `unchanged (version ${ver(a.version)}, bytes ${short(a.sha256)})`;
    else if (verChanged) note = `updated: version ${ver(b.version)} -> ${ver(a.version)}, bytes ${short(b.sha256)} -> ${short(a.sha256)}`;
    else {
      const exposed = [...stillExposed].some((prog) => path.includes('git') && prog.toLowerCase().includes('git')
        || path.includes('curl') && prog.toLowerCase().includes('curl'));
      note = `** SILENT REBUILD — new bytes, SAME version (${ver(a.version)}) ** ${short(b.sha256)} -> ${short(a.sha256)}`
        + (exposed ? `\n      ** INCOMPLETE PATCH: a byte-marker verdict for this program is still EXPOSED after the rebuild **` : '');
      findings.push({ path, before: short(b.sha256), after: short(a.sha256), version: ver(a.version), verdict: exposed ? 'INCOMPLETE PATCH' : 'SILENT REBUILD' });
    }
    p(`  ${path}\n      ${note}`);
  }
  p('');
  const landed = findings.filter((f) => f.verdict === 'FIX LANDED').length;
  const bad = findings.filter((f) => f.verdict === 'REGRESSION — the fix is gone' || f.verdict === 'INCOMPLETE PATCH' || f.verdict === 'SILENT REBUILD').length;
  p(`SUMMARY: ${landed} fix(es) landed · ${bad} regression/incomplete/silent change(s) · ${findings.length} finding(s) total`);
  return { lines, findings };
}

// CLI entry. io: { out, err, exit, now, version } injected for tests.
export async function diffMain(argv, io) {
  const out = io.out ?? ((s) => process.stdout.write(s + '\n'));
  const err = io.err ?? ((s) => process.stderr.write(s + '\n'));
  const sub = argv[0];
  if (sub === 'snapshot') {
    const rest = argv.slice(1);
    const outIdx = rest.findIndex((a) => a === '--out' || a === '-o');
    let outPath = outIdx >= 0 ? rest[outIdx + 1] : '';
    const snap = await buildSnapshot({ now: io.now ?? new Date(), version: io.version ?? '0.0.0' });
    if (!outPath) {
      const stamp = snap.capturedAt.replace(/[:.]/g, '-').slice(0, 19);
      outPath = `wardlatch-snapshot-${stamp}.json`;
    }
    writeFileSync(outPath, JSON.stringify(snap, null, 2));
    out(`snapshot written: ${outPath}`);
    out(`  ${snap.parity.length} byte-marker verdict(s) · ${snap.binaries.filter((b) => b.exists).length}/${snap.binaries.length} tracked binaries present`);
    out(`  os: ${snap.os.product ?? snap.os.platform} ${snap.os.build ?? ''}`);
    return 0;
  }
  if (sub === 'diff') {
    const [bf, af] = argv.slice(1).filter((a) => !a.startsWith('-'));
    if (!bf || !af) { err('usage: wardlatch diff <before.json> <after.json>'); return 2; }
    for (const f of [bf, af]) if (!existsSync(f)) { err(`not found: ${f}`); return 2; }
    let before, after;
    try { before = JSON.parse(readFileSync(bf, 'utf8')); after = JSON.parse(readFileSync(af, 'utf8')); }
    catch (e) { err(`could not read snapshots: ${e.message}`); return 2; }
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
