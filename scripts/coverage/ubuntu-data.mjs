#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Writes the data of the linux-kernel and ubuntu-packages incidents (lib/ubuntu.mjs reads it) from Ubuntu's CVE records,
// for exactly the items the coverage snapshot holds in scope (scripts/coverage/ubuntu.mjs), so the incidents name every
// one of them and the coverage check reads them as named. A maintainer's step, after the refresh:
//
//   node scripts/coverage/refresh.mjs --keep-ubuntu-zip /tmp/ubuntu.zip
//   node scripts/coverage/ubuntu-data.mjs --zip /tmp/ubuntu.zip [--snapshot test/support/fixtures/coverage-snapshot.json]
//
// It writes lib/incidents/linux-kernel.json and lib/incidents/ubuntu-packages.json (their ids are their file names, so
// a refresh replaces them rather than adding one per month). Per standard Ubuntu release and source package: the
// versions Ubuntu built, each fixed version with the CVEs it fixes, and the CVEs listed with no fix yet.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, SNAPSHOT, INCIDENTS } from './check.mjs';
import { eachEntry } from './zip.mjs';
import { isKernel, DESKTOP, STANDARD, cveOf, fixedOf, codenameOf, bits } from './ubuntu.mjs';

const a = process.argv.slice(2);
const opt = (k, d) => { const i = a.indexOf(k); return i < 0 ? d : a[i + 1]; };
const zip = opt('--zip', '');
if (!zip) { console.error('usage: node scripts/coverage/ubuntu-data.mjs --zip <Ubuntu all.zip> [--snapshot file] [--out-dir dir]'); process.exit(2); }
const snapshot = JSON.parse(readFileSync(opt('--snapshot', SNAPSHOT), 'utf8'));
const outDir = opt('--out-dir', INCIDENTS);
const src = (snapshot.sources ?? []).find((s) => s.id === 'osv-ubuntu');
if (!src || !Array.isArray(snapshot.ubuntu) || snapshot.ubuntu.length !== src.inScope) throw new Error('the snapshot has no complete osv-ubuntu read: run scripts/coverage/refresh.mjs first');

const kernelRows = snapshot.ubuntu.filter((u) => u.kernel);
const desktopRows = snapshot.ubuntu.filter((u) => u.packages.some((p) => DESKTOP.test(p)));
const build = (rows) => ({ cves: rows.map((u) => u.cve).sort(), rows: new Map(rows.map((u) => [u.cve, u])), series: {} });
const sets = { kernel: build(kernelRows), packages: build(desktopRows) };
for (const s of Object.values(sets)) s.index = new Map(s.cves.map((c, i) => [c, i]));

// one pass over the archive: every record is read (the same whole-or-nothing reader as the refresh)
let seen = 0;
const hash = (await import('node:crypto')).createHash('sha256');
const entries = eachEntry(zip, (name, data) => {
  hash.update(data);
  const r = JSON.parse(data.toString('utf8'));
  seen++;
  const cve = cveOf(r);
  for (const [kind, s] of Object.entries(sets)) {
    const i = s.index.get(cve);
    if (i === undefined) continue;
    for (const af of r.affected ?? []) {
      const n = af?.package?.name ?? '', eco = String(af?.package?.ecosystem ?? '').match(STANDARD);
      if (!eco || !(kind === 'kernel' ? isKernel(n) : DESKTOP.test(n))) continue;
      const ser = (s.series[eco[1]] ??= { codename: '', packages: {} });
      ser.codename ||= codenameOf(af);
      const p = (ser.packages[n] ??= { versions: new Set(), fixed: new Map(), unfixed: [] });
      if (kind === 'kernel') for (const v of af.versions ?? []) p.versions.add(v);
      const fx = fixedOf(af);
      if (!fx.length) p.unfixed.push(i);
      for (const v of fx) p.fixed.set(v, [...(p.fixed.get(v) ?? []), i]);
    }
  }
});
if (entries !== src.entries || seen !== src.records) throw new Error(`the archive holds ${entries} entries (${seen} records); the snapshot read ${src.entries}: not the same archive`);
const zipSha = hash.digest('hex');
if (src.recordsSha256 && zipSha !== src.recordsSha256) throw new Error('the archive\'s records are not the ones the snapshot read (sha256 differs): use the archive the refresh kept');

const kevOf = (cves) => cves.filter((c) => (snapshot.ubuntu.find((u) => u.cve === c) ?? {}).kev).map((c) => {
  const k = (snapshot.kev ?? []).find((x) => x.cve === c);
  if (!k) throw new Error(`${c} is in CISA's catalog but not among the snapshot's KEV rows in the window: add its row by hand`);
  // CISA gives 21 days for most rows and the snapshot keeps dateAdded only: the due date is read from the catalog's row
  return { cve: c, vendorProject: k.vendorProject, product: k.product, dateAdded: k.dateAdded, dueDate: k.dueDate ?? k.dateAdded };
});
const finish = (s, kind) => {
  const series = {};
  for (const [ser, d] of Object.entries(s.series).sort()) {
    const packages = {};
    for (const [n, p] of Object.entries(d.packages).sort()) {
      const versions = {};
      for (const v of [...p.versions].sort()) { const k = v.slice(0, v.indexOf('-') + 1); (versions[k] ??= []).push(v.slice(k.length)); }
      packages[n] = { ...(kind === 'kernel' ? { versions } : {}), fixed: [...p.fixed].sort((x, y) => x[0].localeCompare(y[0])).map(([v, ix]) => [v, bits(ix, s.cves.length)]), unfixed: bits(p.unfixed, s.cves.length) };
    }
    series[ser] = { codename: d.codename, packages };
  }
  return series;
};

const read = snapshot.read.slice(0, 10);
const ubuntu = { read: snapshot.read, window: snapshot.since, source: src.url, records: src.records, recordsSha256: zipSha, scope: 'Ubuntu priority high or critical, or in CISA\'s KEV catalog, or a kernel flaw with a public exploit' };
const priorities = (cves) => { const c = cves.filter((x) => sets.kernel.rows.get(x)?.priority === 'critical' || sets.packages.rows.get(x)?.priority === 'critical').length; return `${cves.length} (${c} critical)`; };
const common = {
  date: read,
  advisory: 'https://ubuntu.com/security/notices',
  fixPublished: { date: null, why: 'each flaw has its own fix, published by Ubuntu on its own date in a kernel or package update: the check names the fixed version for each, and Ubuntu\'s notices give the dates' },
  sources: ['https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip', 'https://ubuntu.com/security/cves', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
  notUbuntu: 'update the kernel and packages through your distribution\'s own updates and restart. Wardlatch does not read other distributions\' data yet.',
};

const kernel = sets.kernel;
const kernelKev = kevOf(kernel.cves);
const linuxKernel = {
  id: 'linux-kernel', type: 'linux-kernel',
  title: `Linux kernel on Ubuntu: ${kernel.cves.length} flaws Ubuntu rates high or critical, exploited or with exploit code public${kernelKev.length ? ` (${kernelKev.length} exploited)` : ''}, published from ${snapshot.since}`,
  ...common,
  ...(kernelKev.length ? { kev: kernelKev } : {}),
  summary: `Ubuntu's own CVE records for the Linux kernel published since ${snapshot.since}, as OSV's archive held them on ${read}: ${priorities(kernel.cves)} flaws Ubuntu rates high or critical, that CISA lists as exploited, or whose exploit code is public. Wardlatch reads the running kernel's Ubuntu version from /proc/version_signature, finds the kernel package that built it in the data, and compares it with the version Ubuntu fixed each flaw in. A kernel below a fix is EXPOSED; one with every fix while Ubuntu still lists flaws with no fix yet is REVIEW. It runs no program and asks no package manager.`,
  scope: 'flaws in the Linux kernel that Ubuntu rates high or critical, that CISA lists as exploited, or whose exploit code is public',
  ubuntu,
  fix: 'Install Ubuntu\'s kernel update and restart so the new kernel runs: sudo apt update && sudo apt full-upgrade, then restart (the running kernel must be {needed} or later). Livepatch can close some flaws without a restart, but this check reads the kernel version, so it still says EXPOSED until you restart into the updated kernel.',
  reviewFix: 'Keep installing Ubuntu\'s kernel updates as they come (sudo apt update && sudo apt full-upgrade, then restart), and check Ubuntu\'s notices for the flaws listed: some have workarounds before a fix.',
  eolFix: 'Move to a kernel Ubuntu still updates for your release, then restart: sudo apt install linux-generic (or your release\'s HWE kernel, linux-generic-hwe-<release>), then sudo apt full-upgrade.',
  notCovered: 'Ubuntu\'s standard releases only: Ubuntu Pro (ESM, FIPS, Realtime) kernels and other distributions are not read; a kernel Ubuntu did not build (no /proc/version_signature) is UNKNOWN. Livepatch fixes are not read. Only flaws Ubuntu rates high or critical, that CISA lists, or whose exploit code is public (each named in the scope with its source), published in the window; flaws Ubuntu says do not affect a package are not listed for it.',
  cves: kernel.cves,
  series: finish(kernel, 'kernel'),
};

const pk = sets.packages;
const pkKev = kevOf(pk.cves);
const ubuntuPackages = {
  id: 'ubuntu-packages', type: 'ubuntu-packages',
  title: `Ubuntu packages on a desktop or developer machine: ${pk.cves.length} flaw${pk.cves.length === 1 ? '' : 's'} Ubuntu rates high or critical, published from ${snapshot.since}`,
  ...common,
  ...(pkKev.length ? { kev: pkKev } : {}),
  summary: `Ubuntu's own CVE records since ${snapshot.since} for the packages a desktop or developer machine runs (OpenSSL, GnuTLS, glibc, sudo, polkit, OpenSSH, systemd, curl, git, Python, libarchive, NSS, libxml2, Firefox and others), as OSV's archive held them on ${read}: ${priorities(pk.cves)} that Ubuntu rates high or critical, or that CISA lists as exploited. Wardlatch reads the installed versions from dpkg's database and compares each package's source version with Ubuntu's fixed version. It runs no program.`,
  scope: 'flaws Ubuntu rates high or critical in the packages of a desktop or developer machine',
  ubuntu,
  fix: 'Install Ubuntu\'s updates: sudo apt update && sudo apt full-upgrade (packages built from: {packages}), then restart the programs that use them (a restart of the machine does it for all).',
  reviewFix: 'Keep installing Ubuntu\'s updates as they come (sudo apt update && sudo apt full-upgrade), and check Ubuntu\'s notices for the flaws listed.',
  notCovered: 'Ubuntu\'s standard releases and the packages named in the summary only: Ubuntu Pro (ESM) packages, snaps, Flatpaks and programs installed outside apt are not read, and a program still running the old library after an update is not detected.',
  cves: pk.cves,
  series: finish(pk, 'packages'),
};

for (const inc of [linuxKernel, ubuntuPackages]) {
  const file = join(outDir, `${inc.id}.json`);
  writeFileSync(file, JSON.stringify(inc) + '\n');
  console.error(`wrote ${file.replace(ROOT + '/', '')}: ${inc.cves.length} CVEs, ${Object.keys(inc.series).length} releases, ${Object.values(inc.series).reduce((n, s) => n + Object.keys(s.packages).length, 0)} packages, ${readFileSync(file).length} bytes`);
}
