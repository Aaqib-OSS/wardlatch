#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// A one-time look back over CISA's whole Known Exploited Vulnerabilities catalog (every row, any date), not only the
// coverage check's six-month window: the rows Wardlatch neither names in an incident nor declines, kept when the row's
// own words put it on a Mac or a Linux machine. It adds no incident and changes nothing; it writes a list to read.
//
//   curl -sSo kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
//   node scripts/coverage/kev-lookback.mjs kev.json docs/coverage/KEV-LOOKBACK-<date>.md
//
// "Covered" and "declined" are the coverage check's own: items(), namedCves() and check() from check.mjs, run on a
// snapshot that holds every KEV row. That check has no Mac or Linux filter (every KEV row in its window is in scope as
// `exploited`), so the platform rule below is this script's, written for the look back, and every kept row says which
// of its words matched. The feed is read whole or not at all, as scripts/kev-snapshot.mjs reads it.
import { readFileSync, writeFileSync } from 'node:fs';
import { check, namedCves, DECLINED } from './check.mjs';

/** The row's own words → why it is on a Mac or Linux, or null. Rules in order; the first that matches answers. */
export const SCOPE = [
  ['macOS', (r) => /\bmac ?os\b|\bOS X\b|\bmacintosh\b/i.test(r.text), 'the row names macOS'],
  ['Apple', (r) => r.vendorProject === 'Apple' && !/^(iOS|iPadOS|watchOS|tvOS|visionOS)\b/i.test(r.product) && !/\b(iPhone|iOS|iPadOS)\b/.test(r.product), 'an Apple product not limited to iPhone or iPad by its product name (Apple\'s "Multiple Products", Safari and WebKit ship on macOS)'],
  ['Linux', (r) => /\blinux\b/i.test(r.text) && !/\bandroid\b/i.test(`${r.vendorProject} ${r.product}`), 'the row names Linux'],
  ['Browser', (r) => /\b(chromium|chrome|firefox|thunderbird|webkit|safari)\b/i.test(`${r.vendorProject} ${r.product}`) && !/\b(android|ios)\b/i.test(r.product), 'a browser or browser engine with macOS and Linux builds'],
  ['Runtime', (r) => /\b(java|jre|jdk|openssl|sudo|polkit|glibc|bash|openssh|git|curl|xz|php|node\.?js|python|ruby|perl)\b/i.test(r.product), 'a runtime or system component that ships on macOS or Linux'],
];
export function scopeOfRow(v) {
  const r = { vendorProject: String(v.vendorProject ?? ''), product: String(v.product ?? ''), text: [v.vendorProject, v.product, v.vulnerabilityName, v.shortDescription, v.notes].join(' ') };
  for (const [tag, test, why] of SCOPE) if (test(r)) return { tag, why };
  return null;
}

/** The look back → { catalog, rows, named, declined, uncovered, kept: [{ cve, vendorProject, product, dateAdded, tag, why }] }. */
export function lookback(feed, { named = namedCves(), declined = JSON.parse(readFileSync(DECLINED, 'utf8')), today } = {}) {
  const rows = feed.vulnerabilities;
  if (!Array.isArray(rows) || !rows.length || feed.count !== rows.length) throw new Error(`the feed says count ${feed.count} and holds ${Array.isArray(rows) ? rows.length : 'no'} rows: not a whole catalog`);
  const byCve = new Map(rows.map((v) => [v.cveID, v]));
  if (byCve.size !== rows.length) throw new Error('the feed names a CVE twice');
  // the snapshot check() reads, with every row of the catalog in it (the window is the refresh's, not the check's)
  const snapshot = { kev: rows.map((v) => ({ cve: v.cveID, vendorProject: v.vendorProject, product: v.product, name: v.vulnerabilityName, dateAdded: v.dateAdded })) };
  const r = check({ snapshot, named, declined, today });
  const kept = [];
  for (const g of r.gaps) {
    const v = byCve.get(g.key), s = scopeOfRow(v);
    if (s) kept.push({ cve: v.cveID, vendorProject: v.vendorProject, product: v.product, dateAdded: v.dateAdded, ...s });
  }
  kept.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || a.cve.localeCompare(b.cve));
  return { catalog: feed.catalogVersion, released: feed.dateReleased, rows: rows.length, named: r.named.length, declined: r.declined.length, uncovered: r.gaps.length, kept };
}

const cell = (s) => String(s).replaceAll('|', '\\|');
export function markdown(l, date) {
  const by = Object.fromEntries(SCOPE.map(([t]) => [t, l.kept.filter((k) => k.tag === t).length]));
  return [
    `# KEV look back, ${date}`,
    '',
    `CISA's Known Exploited Vulnerabilities catalog ${l.catalog} (released ${l.released}), every row read (${l.rows}), any date added. Written by \`scripts/coverage/kev-lookback.mjs\`; nothing was added to Wardlatch from it.`,
    '',
    `- Named by an incident: ${l.named}. Declined in \`scripts/coverage/declined.json\`: ${l.declined}. Neither: ${l.uncovered}.`,
    `- Of those ${l.uncovered}, **${l.kept.length}** are on a Mac or a Linux machine by the row's own words, listed below; the other ${l.uncovered - l.kept.length} name no Mac, Linux, browser or runtime (Windows, network appliances, phones, server products whose row names no platform).`,
    `- Covered and declined are the coverage check's own (\`check.mjs\` \`items\`, \`namedCves\`, \`check\`). That check has no platform filter: in its six-month window every KEV row is in scope. The platform rule here is the look back's (\`SCOPE\` in the script), matched on the row's vendor, product, name, description and notes; the reason column says which rule matched. Kept by rule: ${SCOPE.map(([t]) => `${t} ${by[t]}`).join(', ')}.`,
    '- A row kept here is a candidate to read, not a finding: a row naming Linux may be an appliance built on it, and a server product whose row names no platform may still run on Linux and is not listed.',
    '',
    '| CVE | Vendor | Product | Added | Why in Mac/Linux scope |',
    '| --- | --- | --- | --- | --- |',
    ...l.kept.map((k) => `| ${k.cve} | ${cell(k.vendorProject)} | ${cell(k.product)} | ${k.dateAdded} | ${cell(k.why)} |`),
    '',
  ].join('\n');
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [feedPath, out] = process.argv.slice(2);
  if (!feedPath || !out || process.argv.length > 4) { console.error('usage: node scripts/coverage/kev-lookback.mjs <known_exploited_vulnerabilities.json> <out.md>'); process.exit(2); }
  const today = new Date().toISOString().slice(0, 10);
  const l = lookback(JSON.parse(readFileSync(feedPath, 'utf8')), { today });
  writeFileSync(out, markdown(l, today));
  console.error(`catalog ${l.catalog}: ${l.rows} rows; named ${l.named}, declined ${l.declined}, neither ${l.uncovered}; ${l.kept.length} on a Mac or Linux by the row's words; wrote ${out}`);
}
