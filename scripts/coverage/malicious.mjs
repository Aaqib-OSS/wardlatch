// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3 (docs/COVERAGE-EXPANSION-PLAN.md): the source `osv-malicious`. OSV's MAL- records for npm and PyPI
// (OpenSSF's malicious-packages data: typosquats, hijacked releases, packages that were malware from the start; almost
// none has a CVE). Read whole from OSV's per-ecosystem archives; every record published since MALICIOUS_FLOOR (or the
// window's start, if that is earlier) and not withdrawn is in scope (class `malicious`), named by the generated incident
// malicious-packages or declined.
import { createHash } from 'node:crypto';
import { eachEntry } from './zip.mjs';
import { ghsaOf } from './ghsa.mjs';

export const ECOSYSTEMS = ['npm', 'PyPI'];

/**
 * A package that was malware stays malware (owner, 13 Dec 2026): the malicious list does not roll with the six-month
 * window. It starts on this fixed date and only grows (about 1,600 records a month in 2026). Every MAL- record ever
 * published would be about 238,000 (192,553 of them in 2025), about twenty times the 2026 list, so the floor is a date
 * and not the beginning; moving it earlier is a size decision, never a quiet one.
 */
export const MALICIOUS_FLOOR = '2026-01-01';
/** The malicious list's start for a window that starts on `since`: the floor, or `since` if that is earlier. */
export const maliciousSince = (since) => (since < MALICIOUS_FLOOR ? since : MALICIOUS_FLOOR);
export const urlOf = (eco) => `https://osv-vulnerabilities.storage.googleapis.com/${eco}/all.zip`;

/**
 * One OSV record → the malicious item it is, or null (not a MAL- record, withdrawn, or published before `since`).
 * → { id, ecosystem, packages: [{ name, versions: [..] | null }], published }. `versions: null` means every release:
 * the record lists none and gives a range from the first release with no end (the package was malware throughout).
 * A range with an end is listed as `ranges`, kept as OSV gives it, never widened to "every release".
 */
export function maliciousOf(r, { since }) {
  if (!r || typeof r.id !== 'string' || !r.id.startsWith('MAL-')) return null;
  if (r.withdrawn) return null;
  const published = String(r.published ?? '').slice(0, 10);
  if (!(published >= since)) return null;
  const packages = [];
  for (const a of r.affected ?? []) {
    const name = a.package?.name;
    if (!name || !ECOSYSTEMS.includes(a.package?.ecosystem)) continue;
    const versions = Array.isArray(a.versions) && a.versions.length ? [...new Set(a.versions.map(String))].sort() : null;
    // a range group, judged on its own: from the first release ("0") with no end means every release
    const whole = (a.ranges ?? []).some((g) => { const ev = g.events ?? []; return ev.some((e) => e.introduced === '0') && !ev.some((e) => e.fixed !== undefined || e.last_affected !== undefined || e.limit !== undefined); });
    // OSV: a release is affected if the list OR a range names it, so an open range from the first release wins over a list
    if (whole) packages.push({ name, versions: null });
    else if (versions) packages.push({ name, versions });
    else packages.push({ name, versions: [], ranges: a.ranges ?? [] });
  }
  if (!packages.length) return null;
  const eco = r.affected.find((a) => ECOSYSTEMS.includes(a.package?.ecosystem)).package.ecosystem;
  return { id: r.id, ecosystem: eco, packages, published };
}

/** Read one archive whole → { entries, records, sha256, items, ghsa }; throws on an entry that is not a JSON record.
 *  `kev` (CISA's CVE numbers, a Set): also keep the archive's GitHub advisories in scope (scripts/coverage/ghsa.mjs). */
export function readArchive(zipFile, eco, since, { kev, malSince = since, ghsaFrom = since } = {}) {
  const hash = createHash('sha256');
  const items = [], ghsa = [];
  let records = 0;
  const entries = eachEntry(zipFile, (name, data) => {
    if (!name.endsWith('.json')) throw new Error(`${urlOf(eco)}: an entry that is not a record (${name}): not read`);
    hash.update(data);
    records++;
    const r = JSON.parse(data.toString('utf8'));
    const m = maliciousOf(r, { since: malSince });
    if (m) items.push(m);
    const g = kev ? ghsaOf(r, { since: ghsaFrom, kev, ecosystem: eco }) : null;
    if (g) ghsa.push(g);
  });
  const byId = (a, b) => a.id.localeCompare(b.id, undefined, { numeric: true });
  items.sort(byId); ghsa.sort(byId);
  return { entries, records, sha256: hash.digest('hex'), items, ghsa };
}
