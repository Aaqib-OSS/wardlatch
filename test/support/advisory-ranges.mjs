// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Reads the fixed versions out of a committed advisory (test/support/fixtures/advisories/) and out of an incident file,
// so test/advisory-fixtures-2026-12-13.test.mjs can hold each incident's ranges to the advisory they were taken from.
// Three advisory shapes are committed: OSV's record (api.osv.dev/v1/vulns/<id>, file <id>.json), a repository advisory
// (GitHub's repos/<owner>/<repo>/security-advisories/<id>, file repo-<id>.json), and GitHub's global record
// (/advisories/<id>, file gh-<id>.json), and a CVE record (cveawg.mitre.org/api/cve/<id>, file cve-<id>.json).
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const ADVISORIES = join(ROOT, 'test', 'support', 'fixtures', 'advisories');
const VERSION = /^\d+(?:\.\d+)+[0-9A-Za-z]*(?:[.-][0-9A-Za-z]+)*$/;   // one way to match each string (CodeQL js/redos): same strings as [.-]?-groups
const split = (s) => String(s ?? '').split(/,\s*/).map((x) => x.trim()).filter((x) => VERSION.test(x));

/** The committed advisory files for a GHSA or CVE id, parsed. */
export function advisoryFiles(id) {
  return readdirSync(ADVISORIES).filter((f) => f === `${id}.json` || f === `repo-${id}.json` || f === `gh-${id}.json` || f === `cve-${id}.json`)
    .map((f) => ({ file: f, body: JSON.parse(readFileSync(join(ADVISORIES, f), 'utf8')) }));
}

/** One advisory body → { fixed, introduced, lastAffected } (Sets) over every package it names. */
export function advisoryRanges(body) {
  const fixed = new Set(), introduced = new Set(), lastAffected = new Set();
  for (const a of body.affected ?? []) {                           // OSV
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) {
      if (e.fixed) fixed.add(e.fixed);
      if (e.introduced && e.introduced !== '0') introduced.add(e.introduced);
    }
  }
  for (const v of body.vulnerabilities ?? []) {                    // GitHub repository or global advisory
    for (const x of split(v.patched_versions)) fixed.add(x);
    for (const x of split(v.first_patched_version?.identifier ?? v.first_patched_version)) fixed.add(x);
    const lo = /(?:>=?\s*|^)(\d+(?:\.\d+)+)\s*(?:-|,)/.exec(String(v.vulnerable_version_range ?? ''));
    if (lo) introduced.add(lo[1]);
  }
  for (const a of body.containers?.cna?.affected ?? []) {          // CVE record (CVE JSON 5)
    for (const v of a.versions ?? []) {
      if (v.status !== 'affected') continue;
      if (VERSION.test(String(v.version))) introduced.add(v.version);
      if (VERSION.test(String(v.lessThan))) fixed.add(v.lessThan);
      if (VERSION.test(String(v.lessThanOrEqual))) lastAffected.add(v.lessThanOrEqual);
    }
  }
  return { fixed, introduced, lastAffected };
}

/** The release right after `v` on its line (4.7.38 → 4.7.39): how a CVE record's "up to and including" maps to a fix. */
export const nextPatch = (v) => v.replace(/(\d+)$/, (d) => String(Number(d) + 1));

const FIXED_KEYS = new Set(['fixed', 'fixedIn', 'minVersion', 'exposedBelow']);
/** An incident → { fixed: Set, bad: Set, ghsa: [ids] }: every version under a key that names a fix, and named bad releases. */
export function incidentRanges(inc) {
  const fixed = new Set(), bad = new Set();
  const walk = (o, key) => {
    if (Array.isArray(o)) for (const x of o) walk(x, key);
    else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) walk(v, k);
    else if (typeof o === 'string' && key === 'badFix') for (const m of o.match(/\d+\.\d+\.\d+/g) ?? []) fixed.add(m);
    else if (typeof o === 'string' && VERSION.test(o)) {
      if (FIXED_KEYS.has(key)) fixed.add(o);
      if (key === 'badVersions') bad.add(o);
    }
  };
  walk(inc, '');
  const ghsa = [...new Set(JSON.stringify(inc).match(/GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}/g) ?? [])].sort();
  const cve = [...new Set(JSON.stringify(inc).match(/CVE-\d{4}-\d{4,}/g) ?? [])].sort();
  return { fixed, bad, ghsa, cve };
}
