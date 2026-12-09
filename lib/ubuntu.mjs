// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Ubuntu's own fixes, read against this machine (linux-kernel-* and ubuntu-packages-* incidents; data written by
// scripts/coverage/ubuntu-data.mjs from Ubuntu's CVE records). Read only: /etc/os-release, /proc/version_signature (the
// running kernel, as Ubuntu built it) and dpkg's database /var/lib/dpkg/status. No program is run, no package manager is
// asked, nothing is fetched.
//
// What the data holds, per standard Ubuntu release and source package: the versions Ubuntu has built, the fixed version
// for each CVE in scope (a bitset over the incident's `cves` list per fixed version), and the CVEs Ubuntu lists as
// affecting that package with no fix released yet. Verdicts:
//   EXPOSED  a fix Ubuntu published is newer than what runs (or is installed, for packages)
//   REVIEW   every published fix is there, but Ubuntu lists flaws in scope with no fix yet; or the data is old
//   SAFE     at or past every fix, and nothing in scope is listed unfixed
//   UNKNOWN  not Ubuntu (or a release built on it), a kernel Ubuntu didn't build, or a version the data can't place
import { readText } from './files.mjs';
import { safe, saw } from './report.mjs';

const fsRead = (p) => readText(p, 64 * 1024 * 1024);
/** How old the data may be before a would-be SAFE becomes REVIEW: Ubuntu publishes kernel fixes every few weeks. */
export const MAX_DATA_AGE_DAYS = 30;

// --- Debian version comparison (deb-version(7)), as dpkg --compare-versions does it ------------------------------
const isDigit = (c) => c >= '0' && c <= '9';
const order = (c) => (c === undefined ? 0 : c === '~' ? -1 : isDigit(c) ? 0 : /[A-Za-z]/.test(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256);
function verrevcmp(a, b) {
  let i = 0, j = 0;
  while (i < a.length || j < b.length) {
    while ((i < a.length && !isDigit(a[i])) || (j < b.length && !isDigit(b[j]))) {
      const x = order(a[i]), y = order(b[j]);
      if (x !== y) return x - y;
      i++; j++;
    }
    while (a[i] === '0') i++;
    while (b[j] === '0') j++;
    let diff = 0;
    while (isDigit(a[i]) && isDigit(b[j])) { if (!diff) diff = a.charCodeAt(i) - b.charCodeAt(j); i++; j++; }
    if (isDigit(a[i])) return 1;
    if (isDigit(b[j])) return -1;
    if (diff) return diff;
  }
  return 0;
}
const VERSION = /^(?:(\d+):)?([0-9][A-Za-z0-9.+~:-]*?)(?:-([A-Za-z0-9.+~]+))?$/;
/** A Debian version → { epoch, upstream, revision }, or null when it isn't one. */
export function debParse(v) {
  const m = String(v ?? '').match(VERSION);
  return m ? { epoch: Number(m[1] ?? 0), upstream: m[2], revision: m[3] ?? '' } : null;
}
/** <0, 0, >0 as dpkg orders the two versions. Throws on a string that isn't a Debian version: never a guess. */
export function debCompare(a, b) {
  const x = debParse(a), y = debParse(b);
  if (!x || !y) throw new Error(`not a Debian version: ${!x ? a : b}`);
  if (x.epoch !== y.epoch) return x.epoch - y.epoch;
  return verrevcmp(x.upstream, y.upstream) || verrevcmp(x.revision, y.revision);
}

// --- what this machine is -------------------------------------------------------------------------------------------
/** os-release(5) → { KEY: value }. */
export function parseOsRelease(text) {
  const out = {};
  for (const line of String(text ?? '').split('\n')) {
    const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (m) out[m[1]] = m[2].trim().replace(/^(["'])(.*)\1$/, '$2');
  }
  return out;
}
/** The Ubuntu release this is, from os-release: Ubuntu's own VERSION_ID, or a release built on Ubuntu (ID_LIKE ubuntu)
 *  by its UBUNTU_CODENAME, matched to the codenames in the data. → { series, data } | { series, data: null } | null. */
export function ubuntuSeries(os, inc) {
  const like = `${os.ID ?? ''} ${os.ID_LIKE ?? ''}`.split(/\s+/);
  if (!like.includes('ubuntu')) return null;
  const all = inc.series ?? {};
  if (os.ID === 'ubuntu' && /^\d\d\.\d\d$/.test(os.VERSION_ID ?? '')) return { series: os.VERSION_ID, data: all[os.VERSION_ID] ?? null };
  const code = os.UBUNTU_CODENAME || (os.ID === 'ubuntu' ? os.VERSION_CODENAME : '');
  const hit = Object.entries(all).find(([, d]) => code && d.codename === code);
  return hit ? { series: hit[0], data: hit[1] } : { series: code || '?', data: null };
}
/** /proc/version_signature ("Ubuntu 6.8.0-45.45-generic 6.8.12") → { version: '6.8.0-45.45', flavour: 'generic' }. */
export function versionSignature(text) {
  const m = String(text ?? '').match(/^Ubuntu (\d[\w.+~]*-\d+\.\d+[\w.+~]*)-([a-z][a-z0-9-]*) \S+\s*$/);
  return m ? { version: m[1], flavour: m[2] } : null;
}
/** Whether a kernel source package name can build a kernel of this flavour (uname's suffix). */
export function nameFits(name, flavour, arch) {
  const f = String(flavour).replace(/-(?:64k|lpae)$/, '');
  const ver = '(?:-\\d+\\.\\d+)?';
  if (f === 'generic') return new RegExp(`^linux(?:-hwe${ver}|-hwe-edge)?$`).test(name) || (arch === 'riscv64' && new RegExp(`^linux-riscv${ver}$`).test(name));
  if (f === 'lowlatency') return new RegExp(`^linux-lowlatency(?:-hwe${ver})?$`).test(name);
  return new RegExp(`^linux-${f.replace(/[^a-z0-9-]/g, '')}${ver}$`).test(name);
}
const prefixOf = (v) => v.slice(0, v.indexOf('-') + 1);
const shapeOf = (v) => v.slice(v.indexOf('-') + 1).replace(/^\d+\.\d+/, '').replace(/\.\d+$/, '');
const versionsOf = (p) => Object.entries(p.versions ?? {}).flatMap(([pre, rest]) => rest.map((r) => pre + r));
/** The source package in a release's data that built `version` of this flavour → names (exactly one is a match). By the
 *  versions Ubuntu built first; a version newer than the data is placed by its line (same upstream, same ~release). */
export function packagesFor(packages, version, flavour, arch) {
  const fit = Object.keys(packages).filter((n) => nameFits(n, flavour, arch));
  const exact = fit.filter((n) => versionsOf(packages[n]).includes(version));
  if (exact.length) return exact;
  return fit.filter((n) => versionsOf(packages[n]).some((v) => prefixOf(v) === prefixOf(version) && shapeOf(v) === shapeOf(version)));
}

// --- the data's bitsets -------------------------------------------------------------------------------------------------
/** The indices a base64 bitset holds (bit i of byte i>>3, low bit first). */
export function indices(b64) {
  const b = Buffer.from(String(b64 ?? ''), 'base64'), out = [];
  for (let i = 0; i < b.length * 8; i++) if ((b[i >> 3] >> (i & 7)) & 1) out.push(i);
  return out;
}
/** One package's state at `version` → { missing: [{ fixed, cves }], need, unfixed: [cve index], total }. */
export function stateAt(pkg, version) {
  const missing = [];
  for (const [fixed, set] of pkg.fixed ?? []) if (debCompare(version, fixed) < 0) missing.push({ fixed, cves: indices(set) });
  const need = missing.map((m) => m.fixed).sort(debCompare).at(-1) ?? '';
  const unfixed = indices(pkg.unfixed);
  const total = new Set([...(pkg.fixed ?? []).flatMap(([, s]) => indices(s)), ...unfixed]).size;
  return { missing, need, unfixed, total };
}

// --- dpkg's database --------------------------------------------------------------------------------------------------
/** /var/lib/dpkg/status → the installed packages: [{ package, version, source, sourceVersion }]. */
export function dpkgInstalled(text) {
  const out = [];
  for (const stanza of String(text ?? '').split(/\n\s*\n/)) {
    const f = {};
    for (const m of stanza.matchAll(/^([A-Za-z-]+):[ \t]*(.*)$/gm)) f[m[1].toLowerCase()] = m[2].trim();
    if (!f.package || !/\bok installed$/.test(f.status ?? '')) continue;
    const src = (f.source ?? '').match(/^(\S+)(?:\s+\(([^)]+)\))?$/);
    out.push({ package: f.package, version: f.version ?? '', source: src?.[1] ?? f.package, sourceVersion: src?.[2] ?? f.version ?? '' });
  }
  return out;
}

// --- shared wording -------------------------------------------------------------------------------------------------
const kevSet = (inc) => new Set((inc.kev ?? []).map((k) => k.cve));
const listCves = (inc, idx, n = 5) => {
  const kev = kevSet(inc);
  const cves = [...new Set(idx)].map((i) => inc.cves[i]).filter(Boolean).sort((a, b) => kev.has(b) - kev.has(a) || a.localeCompare(b));
  return { cves, kev: cves.filter((c) => kev.has(c)), first: cves.slice(0, n).join(', ') + (cves.length > n ? `, and ${cves.length - n} more` : '') };
};
const dataAge = (inc, now) => Math.floor((now - Date.parse(`${inc.ubuntu?.read ?? ''}`)) / 86400000);
const notLinux = (platform, inc) => (platform === 'win32'
  ? { status: 'UNKNOWN', reason: 'not checked on Windows yet (Windows is not supported)' }
  : safe([saw(`this system is ${platform === 'darwin' ? 'macOS' : platform}, not Linux`)], { reason: `not Linux: ${inc.scope}` }));
function whichUbuntu(inc, read) {
  const osText = read('/etc/os-release') ?? read('/usr/lib/os-release');
  if (osText === null || osText === undefined) return { row: { status: 'UNKNOWN', reason: '/etc/os-release could not be read, so which Linux this is was not checked' } };
  const os = parseOsRelease(osText);
  const name = os.PRETTY_NAME || os.NAME || os.ID || 'this Linux';
  const ser = ubuntuSeries(os, inc);
  if (!ser) return { row: { status: 'UNKNOWN', reason: `${name}: not Ubuntu or a release built on it. This check reads Ubuntu's own fixes only, so it can't say whether your distribution has fixed ${inc.scope}: ${inc.notUbuntu}` } };
  if (!ser.data) return { row: { status: 'UNKNOWN', reason: `${name}: Ubuntu ${ser.series}, a release this data does not hold (it holds ${Object.keys(inc.series ?? {}).join(', ')}, the standard releases with records in the window; Ubuntu Pro's are not read)` } };
  return { os, name, ...ser };
}

/** The running kernel against Ubuntu's fixes (linux-kernel-* incidents). */
export function checkLinuxKernel(inc, { platform = process.platform, arch = process.arch, read = fsRead, now = Date.now() } = {}) {
  if (platform !== 'linux') return notLinux(platform, inc);
  const u = whichUbuntu(inc, read);
  if (u.row) return u.row;
  const sigText = read('/proc/version_signature');
  if (sigText === null || sigText === undefined) return { status: 'UNKNOWN', reason: `${u.name}: no /proc/version_signature, so the running kernel is not one Ubuntu built (or /proc could not be read), and it can't be matched to Ubuntu's versions. A kernel you built or installed yourself needs its own source's fixes` };
  const sig = versionSignature(sigText);
  if (!sig) return { status: 'UNKNOWN', reason: `${u.name}: /proc/version_signature reads "${String(sigText).trim().slice(0, 80)}", which this check can't read` };
  const names = packagesFor(u.data.packages ?? {}, sig.version, sig.flavour, arch);
  const kernel = `${sig.version}-${sig.flavour}`;
  if (names.length !== 1) return { status: 'UNKNOWN', reason: `${u.name}: the running kernel ${kernel} ${names.length ? `matches more than one of Ubuntu ${u.series}'s kernel packages (${names.join(', ')})` : `matches none of Ubuntu ${u.series}'s kernel packages in the data`}, so its fixes can't be placed` };
  const pkg = u.data.packages[names[0]];
  const s = stateAt(pkg, sig.version);
  const from = `running kernel ${kernel} (Ubuntu ${u.series}, package ${names[0]}; read from /proc/version_signature)`;
  if (s.missing.length) {
    const l = listCves(inc, s.missing.flatMap((m) => m.cves));
    // a newer kernel of the same flavour already installed, waiting for a restart
    const images = dpkgInstalled(read('/var/lib/dpkg/status') ?? '').filter((p) => new RegExp(`^linux-image-(?:unsigned-)?\\d[\\w.]*-\\d+-${sig.flavour}$`).test(p.package) && debParse(p.version));
    const ready = images.filter((p) => debCompare(p.version, s.need) >= 0).map((p) => p.version).sort(debCompare).at(-1);
    return { status: 'EXPOSED', reason: `${from}: below ${s.need}, Ubuntu's fix for ${l.cves.length} kernel flaw${l.cves.length === 1 ? '' : 's'} it rates high or critical${l.kev.length ? `, ${l.kev.length} of them in CISA's catalog of exploited flaws (${l.kev.join(', ')})` : ''}: ${l.first}${ready ? `. A kernel with these fixes (${ready}) is installed but not running: restart to run it` : ''}`, fix: inc.fix.replaceAll('{needed}', s.need) };
  }
  if (!(pkg.fixed ?? []).length && s.unfixed.length) {
    const l = listCves(inc, s.unfixed);
    return { status: 'REVIEW', reason: `${from}: Ubuntu has published no fix in the window for this kernel line, and lists ${l.cves.length} kernel flaw${l.cves.length === 1 ? '' : 's'} it rates high or critical as affecting it${l.kev.length ? ` (in CISA's catalog: ${l.kev.join(', ')})` : ''}. A line that gets no fixes is usually out of support`, fix: inc.eolFix };
  }
  if (s.unfixed.length) {
    const l = listCves(inc, s.unfixed);
    return { status: 'REVIEW', reason: `${from}: has every fix Ubuntu has published for the flaws in scope, but Ubuntu lists ${l.cves.length} kernel flaw${l.cves.length === 1 ? '' : 's'} it rates high or critical as not yet fixed for ${names[0]}${l.kev.length ? ` (in CISA's catalog: ${l.kev.join(', ')})` : ''}: ${l.first}. No update closes them yet`, fix: inc.reviewFix };
  }
  const age = dataAge(inc, now);
  if (!(age <= MAX_DATA_AGE_DAYS)) return { status: 'REVIEW', reason: `${from}: at or past every fix in this data, but the data was read ${inc.ubuntu?.read} (${age} days ago): Ubuntu may have published newer fixes`, fix: inc.reviewFix };
  return safe([saw(`/etc/os-release: ${u.name}`), saw(`/proc/version_signature: ${String(sigText).trim()}`)], { reason: `${from}: at or past every fix Ubuntu has published for the ${s.total} kernel flaws in scope it lists for ${names[0]} (data read ${inc.ubuntu?.read})` });
}

/** The installed packages of a desktop or developer machine against Ubuntu's fixes (ubuntu-packages-* incidents). */
export function checkUbuntuPackages(inc, { platform = process.platform, read = fsRead, now = Date.now() } = {}) {
  if (platform !== 'linux') return notLinux(platform, inc);
  const u = whichUbuntu(inc, read);
  if (u.row) return u.row;
  const status = read('/var/lib/dpkg/status');
  if (status === null || status === undefined) return { status: 'UNKNOWN', reason: `${u.name}: /var/lib/dpkg/status could not be read, so the installed packages were not checked` };
  const installed = dpkgInstalled(status);
  const exposed = [], open = [], fine = [];
  for (const [src, pkg] of Object.entries(u.data.packages ?? {})) {
    for (const v of [...new Set(installed.filter((p) => p.source === src).map((p) => p.sourceVersion))]) {
      if (!debParse(v)) return { status: 'UNKNOWN', reason: `${u.name}: ${src}'s installed version "${v}" can't be read` };
      const s = stateAt(pkg, v);
      if (s.missing.length) exposed.push({ src, v, s, l: listCves(inc, s.missing.flatMap((m) => m.cves)) });
      else if (s.unfixed.length) open.push({ src, v, l: listCves(inc, s.unfixed) });
      else fine.push(`${src} ${v}`);
    }
  }
  const at = `Ubuntu ${u.series} (read from /etc/os-release and /var/lib/dpkg/status)`;
  if (exposed.length) return { status: 'EXPOSED', reason: `${at}: ${exposed.map((x) => `${x.src} ${x.v} is below ${x.s.need}, Ubuntu's fix for ${x.l.first}${x.l.kev.length ? ` (in CISA's catalog: ${x.l.kev.join(', ')})` : ''}`).join('; ')}`, fix: inc.fix.replaceAll('{packages}', exposed.map((x) => x.src).join(' ')) };
  if (open.length) return { status: 'REVIEW', reason: `${at}: every fix Ubuntu has published is installed, but it lists flaws it rates high or critical with no fix yet in ${open.map((x) => `${x.src} ${x.v} (${x.l.first})`).join('; ')}`, fix: inc.reviewFix };
  const age = dataAge(inc, now);
  if (fine.length && !(age <= MAX_DATA_AGE_DAYS)) return { status: 'REVIEW', reason: `${at}: ${fine.join(', ')} at or past every fix in this data, but the data was read ${inc.ubuntu?.read} (${age} days ago): Ubuntu may have published newer fixes`, fix: inc.reviewFix };
  return safe([saw(`/etc/os-release: ${u.name}`), saw(`/var/lib/dpkg/status: ${installed.length} installed packages`)], { reason: fine.length ? `${at}: ${fine.join(', ')}: at or past every fix Ubuntu has published for the flaws in scope (data read ${inc.ubuntu?.read})` : `${at}: none of the packages in scope (${Object.keys(u.data.packages ?? {}).join(', ')}) is installed` });
}
