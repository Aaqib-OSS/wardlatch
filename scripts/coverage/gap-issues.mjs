#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The coverage sweep's last step (.github/workflows/coverage-sweep.yml; docs/COVERAGE-PROTOCOL.md). Two modes:
//
//   node scripts/coverage/gap-issues.mjs check.json --out COVERAGE-GAPS.md   (the sweep: render the whole gap list to
//                                                                             one Markdown file; no network, no gh)
//   node scripts/coverage/gap-issues.mjs check.json --repo owner/name         (legacy: one GitHub issue per gap)
//
// The sweep uses --out: it writes one tracked file (published as the run's job summary and a COVERAGE-GAPS.md artifact)
// instead of one issue per gap, so the Issues tab stays clean and the sweep's token can stay read-only. The legacy
// --repo mode (one issue per item, Ubuntu- and malicious-only items sharing one each, reopened while the item stays a
// gap) is kept for callers that still want issues. A human writes the incident or the decline. A check that was not a
// complete read renders/files nothing and exits 1.
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { FIRST, classFirst } from './check.mjs';

export const LABEL = 'coverage-gap';
export { FIRST, classFirst };
/** "Coverage gap: <key> (<classes>)", the identity and equivalence classes named first. */
export const titleOf = (g) => `Coverage gap: ${g.key} (${[...g.classes].sort((a, b) => (FIRST.includes(b) - FIRST.includes(a)) || a.localeCompare(b)).join(', ')})`;
export const prefixOf = (key) => `Coverage gap: ${key} (`;

/** The issue text for one gap: what the source says, where, and what a maintainer does next. */
export function bodyOf(g, { read, since } = {}) {
  return [
    `The daily coverage sweep (snapshot read ${read ?? '?'}, window from ${since ?? '?'}) found an item in a class Wardlatch covers that no incident names and no decline covers.`,
    '',
    `- Item: ${g.key}`,
    `- Classes: ${g.classes.join(', ')}`,
    `- Source: ${g.source}${g.kev ? ` (CISA KEV, added ${g.kev.dateAdded})` : ''}`,
    `- Component: ${g.component}`,
    `- Impact: ${g.impact}`,
    ...(g.releases?.length ? [`- Fixed in: ${g.releases.join('; ')}`] : []),
    ...(g.cert ? [`- CERT/CC: ${g.cert}`] : []),
    '',
    'Next: write an incident that names it, or add a one-line decline with a review date to scripts/coverage/declined.json (docs/COVERAGE-PROTOCOL.md). This issue is reopened by the sweep while the item stays a gap.',
  ].join('\n');
}

/**
 * The actions for a check result against the issues that exist (`existing`: [{ number, title, state }]).
 * → [{ do: 'create' | 'edit' | 'reopen', number?, title, body }]: one per gap, class first.
 */
/** The key of the one issue that holds every Ubuntu-only gap (below). */
export const UBUNTU_KEY = 'osv-ubuntu';
/** A gap that only Ubuntu's records hold, and that CISA does not list: one of many a day, settled together by
 *  regenerating the linux-kernel and ubuntu-packages data, so they share one issue instead of one each. */
export const ubuntuOnly = (g) => g.source === 'osv-ubuntu' && !(g.classes ?? []).includes('exploited');

/** The one issue for the Ubuntu-only gaps: how many, which (the first 100), and the two commands that settle them. */
export function ubuntuBody(gs, { read, since } = {}) {
  return [
    `The daily coverage sweep (snapshot read ${read ?? '?'}, window from ${since ?? '?'}) found ${gs.length} item${gs.length === 1 ? '' : 's'} in Ubuntu's records (the kernel or a desktop package, Ubuntu priority high or critical) that the linux-kernel and ubuntu-packages incidents do not name yet. Ubuntu publishes such records most days, so they are held here in one issue rather than one each; anything CISA lists as exploited still gets its own issue.`,
    '',
    ...gs.slice(0, 100).map((g) => `- ${g.key}: ${g.component} (${g.impact})`),
    ...(gs.length > 100 ? [`- and ${gs.length - 100} more`] : []),
    '',
    'Next: regenerate the data and commit it: `node scripts/coverage/refresh.mjs --keep-ubuntu-zip /tmp/ubuntu.zip`, then `node scripts/coverage/ubuntu-data.mjs --zip /tmp/ubuntu.zip` (docs/COVERAGE-PROTOCOL.md). This issue is reopened by the sweep while any such item stays a gap.',
  ].join('\n');
}

/** OSV's malicious-package records (phase 3): dozens a day, settled by one regeneration, so they share one issue too. */
export const MALICIOUS_KEY = 'osv-malicious';
export const maliciousOnly = (g) => g.source === 'osv-malicious';
export function maliciousBody(gs, { read, since } = {}) {
  return [
    `The daily coverage sweep (snapshot read ${read ?? '?'}, window from ${since ?? '?'}) found ${gs.length} record${gs.length === 1 ? '' : 's'} in OSV's malicious-package data (npm and PyPI) that the malicious-packages incident does not name yet. OSV publishes such records every day, so they are held here in one issue rather than one each.`,
    '',
    ...gs.slice(0, 100).map((g) => `- ${g.key}: ${g.component}`),
    ...(gs.length > 100 ? [`- and ${gs.length - 100} more`] : []),
    '',
    'Next: regenerate the list and commit it: `node scripts/coverage/refresh.mjs`, then `node scripts/coverage/malicious-incident.mjs` (docs/COVERAGE-PROTOCOL.md). This issue is reopened by the sweep while any such record stays a gap.',
  ].join('\n');
}

/** The three lists a script writes whole from their source, where new records arrive most days. */
export const REGENERATED = ['osv-ubuntu', 'osv-malicious', 'osv-ghsa'];
/** How many of those may wait for the next regeneration before the sweep fails on them too. */
export const WAITING_MAX = 500;
/** A new record in a regenerated list that nobody is known to be exploiting: settled by the next regeneration. */
export const waiting = (g) => REGENERATED.includes(g.source) && !(g.classes ?? []).includes('exploited') && !g.kev;

/**
 * Why the sweep must fail, or [] (24 Dec 2026). It failed on every gap, and OSV lists new malicious packages every hour,
 * so it was red on every run and a red run said nothing. New records in the regenerated lists are now a warning, until
 * WAITING_MAX of them wait. Everything else still fails: an incomplete read, a decline that is past its date or badly
 * written, anything CISA or the vendor calls exploited, and any gap from Apple, CERT/CC, Chrome, GitLab or a source
 * this list does not know.
 */
export function mustFail(result) {
  if (!result?.complete) return ['the read was not complete'];
  if (result.ok) return [];
  const gaps = result.gaps ?? [];
  const wait = gaps.filter(waiting), now = gaps.filter((g) => !waiting(g));
  const why = [];
  if (now.length) why.push(`${now.length} gap(s) that cannot wait: ${now.map((g) => g.key).join(', ')}`);
  if (wait.length > WAITING_MAX) why.push(`${wait.length} records wait for a regeneration (at most ${WAITING_MAX})`);
  // the check failed for something that is not a gap (a decline past its date, or badly written), or for no reason given
  if (!gaps.length || (result.expired ?? []).length || (result.badDeclines ?? []).length) why.push('the check failed for a reason that is not a gap');
  return why;
}

/** The classes of one gap, identity/equivalence first, as a comma-joined string. */
const classesOf = (g) => [...(g.classes ?? [])].sort((a, b) => (FIRST.includes(b) - FIRST.includes(a)) || a.localeCompare(b)).join(', ');

/**
 * The whole gap list as one Markdown document: the tracked file the sweep publishes (its job summary and a
 * COVERAGE-GAPS.md artifact) in place of one issue per gap. Individual gaps go in a table; the Ubuntu-only and
 * malicious-package records keep their shared, summarised sections.
 */
export function markdown(result) {
  if (!result?.complete) throw new Error(`the coverage check was not a complete read (${(result?.why ?? ['no result']).join('; ')}): nothing rendered`);
  const gaps = result.gaps ?? [];
  const ubuntu = classFirst(gaps.filter(ubuntuOnly));
  const mal = classFirst(gaps.filter(maliciousOnly));
  const rest = classFirst(gaps.filter((g) => !ubuntuOnly(g) && !maliciousOnly(g)));
  const cell = (s) => String(s ?? '').replace(/[\\|]/g, '\\$&').replace(/\s*\n+\s*/g, ' ').trim();
  const row = (g) => `| ${cell(g.key)} | ${cell(classesOf(g))} | ${cell(g.component)} | ${cell(g.impact)}${g.kev ? ` (CISA KEV, ${cell(g.kev.dateAdded)})` : ''} | ${cell((g.releases ?? []).join('; ')) || '—'} | ${cell(g.source)} |`;
  const lines = [
    '# Wardlatch coverage gaps',
    '',
    'In-class fixes that no incident names yet and no decline covers — the output of the coverage sweep ' +
      '([docs/COVERAGE-PROTOCOL.md](docs/COVERAGE-PROTOCOL.md)). This committed file is a snapshot; the always-current ' +
      'list is in each [Coverage sweep](../../actions/workflows/coverage-sweep.yml) run — its job summary and the ' +
      '`COVERAGE-GAPS.md` artifact. A gap is settled by an incident that names it, or a one-line decline in ' +
      '`scripts/coverage/declined.json`. The sweep files no GitHub issues, and its token is read-only.',
    '',
    `Snapshot read ${result.read ?? '?'}; window from ${result.since ?? '?'}. ` +
      `${rest.length} individual gap${rest.length === 1 ? '' : 's'}` +
      `${ubuntu.length ? `, plus ${ubuntu.length} Ubuntu-only` : ''}` +
      `${mal.length ? `, plus ${mal.length} malicious-package record${mal.length === 1 ? '' : 's'}` : ''}.`,
    '',
  ];
  if (rest.length) lines.push('## Items', '', '| Key | Classes | Component | Impact | Fixed in | Source |', '| --- | --- | --- | --- | --- | --- |', ...rest.map(row), '');
  if (ubuntu.length) lines.push('## Ubuntu-only', '', `${ubuntu.length} item${ubuntu.length === 1 ? '' : 's'} in Ubuntu's records not yet named by the linux-kernel / ubuntu-packages incidents. Settled by \`node scripts/coverage/refresh.mjs --keep-ubuntu-zip /tmp/ubuntu.zip\` then \`node scripts/coverage/ubuntu-data.mjs --zip /tmp/ubuntu.zip\`.`, '', ...ubuntu.slice(0, 100).map((g) => `- ${g.key}: ${g.component} (${g.impact})`), ...(ubuntu.length > 100 ? [`- and ${ubuntu.length - 100} more`] : []), '');
  if (mal.length) lines.push('## Malicious packages', '', `${mal.length} record${mal.length === 1 ? '' : 's'} in OSV's malicious-package data not yet named. Settled by \`node scripts/coverage/refresh.mjs\` then \`node scripts/coverage/malicious-incident.mjs\`.`, '', ...mal.slice(0, 100).map((g) => `- ${g.key}: ${g.component}`), ...(mal.length > 100 ? [`- and ${mal.length - 100} more`] : []), '');
  if (!gaps.length) lines.push('_No gaps: every in-class fix is named by an incident or covered by a decline._', '');
  return lines.join('\n') + '\n';
}

export function plan(result, existing) {
  if (!result?.complete) throw new Error(`the coverage check was not a complete read (${(result?.why ?? ['no result']).join('; ')}): no issues filed`);
  const find = (key) => existing.find((i) => typeof i.title === 'string' && i.title.startsWith(prefixOf(key)));
  const act = (key, title, body) => {
    const has = find(key);
    if (!has) return { do: 'create', title, body };
    return { do: String(has.state).toUpperCase() === 'CLOSED' ? 'reopen' : 'edit', number: has.number, title, body };
  };
  const grouped = classFirst((result.gaps ?? []).filter(ubuntuOnly));
  const one = grouped.length ? [act(UBUNTU_KEY, `Coverage gap: ${UBUNTU_KEY} (${grouped.length} item${grouped.length === 1 ? '' : 's'}, linux)`, ubuntuBody(grouped, result))] : [];
  const mal = classFirst((result.gaps ?? []).filter(maliciousOnly));
  if (mal.length) one.push(act(MALICIOUS_KEY, `Coverage gap: ${MALICIOUS_KEY} (${mal.length} record${mal.length === 1 ? '' : 's'}, malicious)`, maliciousBody(mal, result)));
  return [...one, ...classFirst((result.gaps ?? []).filter((g) => !ubuntuOnly(g) && !maliciousOnly(g))).map((g) => {
    return act(g.key, titleOf(g), bodyOf(g, result));
  })];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const a = process.argv.slice(2);
  const file = a[0];
  const out = a.includes('--out') ? a[a.indexOf('--out') + 1] : null;
  if (!file || (out !== null && !out)) { console.error('usage: node scripts/coverage/gap-issues.mjs <check.json> (--out <file.md> | --repo owner/name)'); process.exit(2); }

  // File mode (the sweep): render the whole gap list to one Markdown file. No network, no gh, no issues.
  if (out) {
    const result = JSON.parse(readFileSync(file, 'utf8'));
    let md;
    try { md = markdown(result); } catch (e) { console.error(e.message); process.exit(1); }
    writeFileSync(out, md);
    const why = mustFail(result), n = (result.gaps ?? []).filter(waiting).length;
    console.log(`wrote ${out} (${(result.gaps ?? []).length} gap(s)); ${result.ok ? 'the check passed' : why.length ? `the check failed: ${why.join('; ')}` : 'only new records in regenerated lists'}`);
    if (n && !why.length) console.log(`::warning::${n} new record(s) wait for the next regeneration of the coverage lists`);
    process.exitCode = why.length ? 1 : 0;
    // fall through to end of module (the issue path below is skipped)
  } else {

  const repo = a.includes('--repo') ? a[a.indexOf('--repo') + 1] : process.env.GITHUB_REPOSITORY;
  if (!repo) { console.error('usage: node scripts/coverage/gap-issues.mjs <check.json> (--out <file.md> | --repo owner/name)'); process.exit(2); }
  const gh = (...args) => execFileSync('gh', [...args, '-R', repo], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
  const result = JSON.parse(readFileSync(file, 'utf8'));
  let actions;
  try {
    actions = plan(result, result.gaps?.length ? JSON.parse(gh('issue', 'list', '--label', LABEL, '--state', 'all', '--limit', '1000', '--json', 'number,title,state')) : []);
  } catch (e) { console.error(e.message); process.exit(1); }
  if (actions.length) gh('label', 'create', LABEL, '--color', 'B60205', '--description', 'An in-class fix no incident names and no decline covers', '--force');
  for (const x of actions) {
    if (x.do === 'create') gh('issue', 'create', '--title', x.title, '--body', x.body, '--label', LABEL);
    else {
      if (x.do === 'reopen') gh('issue', 'reopen', String(x.number));
      gh('issue', 'edit', String(x.number), '--title', x.title, '--body', x.body, '--add-label', LABEL);
    }
    console.log(`${x.do} ${x.number ?? ''} ${x.title}`.replace(/ {2}/, ' '));
  }
  console.log(`${actions.length} gap issue(s) filed or updated; ${result.ok ? 'the check passed' : 'the check failed'}`);
  process.exitCode = result.ok ? 0 : 1;
  }
}
