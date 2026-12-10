#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3c: writes lib/incidents/chrome-releases.json from the coverage snapshot's `chrome` flaws and `chromeReleases`
// builds (the source chrome-releases, scripts/coverage/chrome.mjs): every flaw in Google's desktop posts in the window
// that Google rates critical, says is exploited in the wild, or CISA lists, each with its first fixed build per release
// line, judged by lib/binaries.mjs judgeFixTable. A flaw another incident already names (chrome-2026-11's) is left to
// that incident. Regenerate after each refresh; never edit by hand.
// Usage: node scripts/coverage/chrome-incident.mjs [snapshot] [incident] [--kev <catalog>]
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ID_RE } from './check.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const num = (v) => v.split('.').map(Number);
const cmp = (a, b) => { const x = num(a), y = num(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d; } return 0; };
const PLIST = '<key>CFBundleShortVersionString</key>\\s*<string>(\\d+(?:\\.\\d+)+)</string>';
const RELAUNCH = "this Chrome, as installed, has the fixes; if Chrome was open when it updated, it runs the old version until it restarts (Chrome's menu shows Relaunch), and Wardlatch can't see which version is running";

export function build(snap, { elsewhere = new Set(), kevRows = [] } = {}) {
  const fixes = (snap.chrome ?? []).filter((c) => !elsewhere.has(c.cve));
  if (!fixes.length) throw new Error('the snapshot holds no Chrome flaws to name');
  const releases = snap.chromeReleases ?? [];
  // the channel's newest line, and its first build there (a post's ".58/.59" are both fixed builds: the lower one is named)
  const latest = (ch) => {
    const of = releases.filter((r) => r.channel === ch).sort((a, b) => cmp(a.v, b.v));
    if (!of.length) return undefined;
    const top = of.at(-1);
    return of.find((r) => r.date === top.date && r.v.split('.')[0] === top.v.split('.')[0]).v;
  };
  const stable = latest('Stable Channel'), extended = latest('Extended Stable');
  if (!stable) throw new Error('no Stable Channel build in the snapshot');
  const newest = fixes.map((f) => f.date).sort().at(-1);
  const kev = fixes.filter((f) => f.kev).map((f) => {
    const row = kevRows.find((k) => k.cve === f.cve);
    if (!row) throw new Error(`${f.cve} is in CISA's catalog and its row is not in the catalog given`);
    return { cve: row.cve, vendorProject: row.vendorProject, product: row.product, dateAdded: row.dateAdded, dueDate: row.dueDate };
  });
  const latestText = `Google's latest builds in the snapshot are Stable ${stable}${extended ? ` and Extended Stable ${extended}` : ''}: update Chrome and relaunch it`;
  const files = [
    { path: '/Applications/Google Chrome.app/Contents/Info.plist', re: PLIST, label: 'Mac app', reviewWhenFixed: RELAUNCH },
    { path: '~/Applications/Google Chrome.app/Contents/Info.plist', re: PLIST, label: 'Mac app', reviewWhenFixed: RELAUNCH },
    { path: '/var/lib/dpkg/status', presentRe: '^Package: google-chrome-stable$', re: '^Package: google-chrome-stable\\nStatus: install ok installed\\n(?:[^\\n]+\\n)*?Version: (\\d+(?:\\.\\d+)+)', label: 'Debian or Ubuntu package', maxBytes: 33554432, reviewWhenFixed: RELAUNCH },
  ];
  return {
    id: 'chrome-releases',
    type: 'installs',
    title: `Google Chrome: the ${fixes.length} flaws Google rated critical or exploited since ${snap.since}`,
    date: newest,
    // each flaw has its own fix day (fixTable.fixes[].date), so the check as a whole has none
    fixPublished: { date: null, why: `each of the ${fixes.length} flaws has its own day, from Google's posts of ${snap.since} to ${newest}: versionFiles.fixTable.fixes[].date` },
    ...(kev.length ? { kev } : {}),
    summary: `Google's Chrome Releases blog lists the security fixes of every Chrome update. From ${snap.since} to ${newest} its desktop posts (Stable, Extended Stable and Early Stable) name ${fixes.length} flaws, not counted in another check, that Google rates critical${fixes.some((f) => f.itw) ? ', says are exploited in the wild,' : ''} or CISA lists as exploited. This check reads the version of Chrome that is installed (the app's Info.plist on a Mac, dpkg's record on Debian and Ubuntu), never starts it, and compares it with the first fixed build of each flaw on that version's release line. A version below any of them is EXPOSED and the check names the flaws it lacks. A version on a newer line than every fixed one is SAFE for a flaw only if Google published a build of that line, at or below it, after the fix: Chrome's Early Stable builds can ship before a fix, and then the answer is REVIEW.`,
    advisory: 'https://chromereleases.googleblog.com/',
    sources: ['https://chromereleases.googleblog.com/feeds/posts/default'],
    versionFiles: {
      product: 'Google Chrome',
      fixTable: { product: 'Google Chrome', vendor: 'Google', scope: 'Google rated critical or exploited', since: `${snap.since}T00:00:00Z`, latestText, fixes: fixes.map(({ cve, severity, itw, kev: k, fixed, date }) => ({ cve, severity, ...(itw ? { itw } : {}), ...(k ? { kev: true } : {}), date, fixed })), releases: releases.map(({ v, date }) => ({ v, date })) },
      files,
      fix: `Update Chrome to ${stable} or later${extended ? ` (on the Extended Stable channel, ${extended} or later)` : ''}: open Chrome, go to Settings, About Chrome, let it update, then press Relaunch. On Debian or Ubuntu: sudo apt update && sudo apt install --only-upgrade google-chrome-stable, then restart Chrome.`,
      lookedIn: "the Info.plist of Google Chrome in /Applications and ~/Applications, and dpkg's record of google-chrome-stable",
    },
    reviewFix: "Restart Chrome (Chrome's menu shows Relaunch when an update is waiting), so the version that runs is the one installed.",
    safeText: 'no Google Chrome found in the places this check reads',
    notCovered: "Flaws Google rates high, medium or low (Chrome's own updater fixes them with the same builds); Chrome's beta, dev and canary channels; Chrome installed by snap, Flatpak or an RPM; Chromium and the browsers built on it (chrome-2026-11 reads Brave, Vivaldi and Edge for its own flaw); ChromeOS, Android and iOS; Windows. A flaw before the window is not named here; a Chrome older than the window's builds lacks the window's fixes and is EXPOSED for them.",
    fixesFrom: { read: snap.read, window: snap.since, note: 'versionFiles.fixTable: written by scripts/coverage/chrome-incident.mjs from the coverage snapshot' },
  };
}

function main() {
  const args = process.argv.slice(2);
  const flag = (k) => { const i = args.indexOf(k); if (i < 0) return ''; const v = args[i + 1]; args.splice(i, 2); return v; };
  const kevFile = flag('--kev');
  const snapPath = args[0] ?? join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json');
  const incPath = args[1] ?? join(ROOT, 'lib', 'incidents', 'chrome-releases.json');
  const snap = JSON.parse(readFileSync(snapPath, 'utf8'));
  const dir = dirname(incPath);
  // left to another incident only when that one reads Google Chrome itself (chrome-2026-11): an incident naming the CVE
  // for another program (a distribution's chromium package) would leave an installed Chrome unjudged for it
  const elsewhere = new Set(readdirSync(dir).filter((n) => n.endsWith('.json') && n !== basename(incPath)).map((n) => readFileSync(join(dir, n), 'utf8')).filter((t) => t.includes('Google Chrome.app/')).flatMap((t) => t.match(ID_RE) ?? []));
  const kevRows = kevFile ? JSON.parse(readFileSync(kevFile, 'utf8')).vulnerabilities.map((v) => ({ cve: v.cveID, ...v })) : (snap.kev ?? []);
  const inc = build(snap, { elsewhere, kevRows });
  // one flaw and one build per line, so a regeneration diff shows exactly what changed
  const out = JSON.stringify(inc, null, 2)
    .replace(/\{\n\s+"cve": [\s\S]*?\n\s+\}\n\s+\}/g, (m) => JSON.stringify(JSON.parse(m)))
    .replace(/\{\n\s+"v": ("[^"]+"),\n\s+"date": ("[^"]+")\n\s+\}/g, '{"v": $1, "date": $2}');
  writeFileSync(incPath, out + '\n');
  console.log(`wrote ${incPath}: ${inc.versionFiles.fixTable.fixes.length} flaws, ${inc.versionFiles.fixTable.releases.length} builds; ${(snap.chrome ?? []).length - inc.versionFiles.fixTable.fixes.length} named elsewhere`);
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
