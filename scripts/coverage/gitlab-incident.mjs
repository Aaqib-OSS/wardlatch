#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Phase 3c: writes lib/incidents/gitlab-releases.json from the coverage snapshot's `gitlab` flaws (the source
// gitlab-releases, scripts/coverage/gitlab.mjs): every flaw in GitLab's patch releases in the window that GitLab scores
// 9.0 or more, rates Critical, or CISA lists, judged by GitLab's own Impacted Versions ranges and later backports
// (lib/binaries.mjs judgeFixTable). Only GitLab CE/EE's own version is read: a flaw in another GitLab product (the AI
// Gateway) is left out here and declined in scripts/coverage/declined.json. A flaw another incident that reads GitLab
// already names is left to that incident. Regenerate after each refresh; never edit by hand.
// Usage: node scripts/coverage/gitlab-incident.mjs [snapshot] [incident] [--kev <catalog>]
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ID_RE } from './check.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const num = (v) => v.split('.').map(Number);
const cmp = (a, b) => { const x = num(a), y = num(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d; } return 0; };
export const READ = /^GitLab (CE\/EE|EE|CE)$/;
const VER = '(\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.]+)?)';

export function build(snap, { elsewhere = new Set(), kevRows = [] } = {}) {
  const fixes = (snap.gitlab ?? []).filter((g) => READ.test(g.product) && !elsewhere.has(g.cve));
  if (!fixes.length) throw new Error('the snapshot holds no GitLab CE/EE flaws to name');
  const kev = fixes.filter((f) => f.kev).map((f) => {
    const row = kevRows.find((k) => k.cve === f.cve);
    if (!row) throw new Error(`${f.cve} is in CISA's catalog and its row is not in the catalog given`);
    return { cve: row.cve, vendorProject: row.vendorProject, product: row.product, dateAdded: row.dateAdded, dueDate: row.dueDate };
  });
  const newest = fixes.map((f) => f.date).sort().at(-1);
  // the newest fixed build on each line any flaw names: the release to move to on that line
  const top = new Map();
  for (const f of fixes) for (const v of [...f.ranges.filter((r) => !r.wholeLine).map((r) => r.before), ...(f.backports ?? [])]) {
    const line = v.split('.').slice(0, 2).join('.');
    if (!top.has(line) || cmp(v, top.get(line)) > 0) top.set(line, v);
  }
  const lines = [...top.entries()].sort((a, b) => cmp(b[0], a[0])).slice(0, 4).map(([, v]) => v);
  const latestText = `upgrade to the newest patch release of a supported line (${lines.join(', ')} or later on the same line)`;
  const ee = fixes.filter((f) => f.product === 'GitLab EE').map((f) => f.cve);
  return {
    id: 'gitlab-releases',
    type: 'installs',
    title: `GitLab: the ${fixes.length} flaws GitLab rated critical since ${snap.since}`,
    date: newest,
    fixPublished: { date: null, why: `each of the ${fixes.length} flaws has its own day, from GitLab's patch releases of ${snap.since} to ${newest}: versionFiles.fixTable.fixes[].date` },
    ...(kev.length ? { kev } : {}),
    summary: `GitLab's patch release pages list each security fix with the versions it affects. From ${snap.since} to ${newest} they name ${fixes.length} flaws in GitLab CE/EE, not counted in another check, that GitLab scores 9.0 or more (CVSS), rates Critical in its own table (a bundled library's flaw, such as Ruby's or git's), or CISA lists as exploited. This check reads the version of a self-managed GitLab (its version files under /opt/gitlab, or a self-compiled /home/git/gitlab), runs nothing and contacts nothing, and compares it with each flaw's Impacted Versions as GitLab states them, and with the older lines GitLab later backported the fix to. A version in any affected range is EXPOSED and the flaws are named.${ee.length ? ` ${ee.join(', ')} ${ee.length === 1 ? 'is' : 'are'} in GitLab EE only, and ${ee.length === 1 ? 'is' : 'are'} reported for a CE install too: the version files read here don't all say which edition is installed.` : ''}`,
    advisory: 'https://docs.gitlab.com/releases/',
    sources: ['https://docs.gitlab.com/releases/patch-releases.xml'],
    versionFiles: {
      product: 'GitLab',
      fixTable: { product: 'GitLab', vendor: 'GitLab', scope: 'GitLab rated critical', since: `${snap.since}T00:00:00Z`, latestText, fixes: fixes.map(({ cve, cvss, product, ranges, backports, date, kev: k }) => ({ cve, ...(cvss != null ? { cvss } : {}), ...(product !== 'GitLab CE/EE' ? { product } : {}), ...(k ? { kev: true } : {}), date, ranges, ...(backports?.length ? { backports } : {}) })) },
      files: [
        { path: '/opt/gitlab/version-manifest.txt', re: `^gitlab-(?:ce|ee|fips|jh) ${VER}`, label: 'Linux package', group: 'linux-package' },
        { path: '/opt/gitlab/embedded/service/gitlab-rails/VERSION', re: `^${VER}`, label: 'Linux package', group: 'linux-package' },
        { path: '/home/git/gitlab/VERSION', re: `^${VER}`, label: 'self-compiled', reviewWhenFixed: "this version has GitLab's fixes, but some of them update a library the Linux package bundles (Ruby, git), which a self-compiled install brings itself: check that your Ruby and git carry the fixes GitLab's patch release pages name" },
      ],
      fix: `Upgrade GitLab to the newest patch release of a supported line (${lines.join(', ')} or later on the same line); a line with no patch is end of life: move to a supported one. GitLab's patch release pages have the upgrade notes.`,
      lookedIn: 'GitLab\'s version files under /opt/gitlab and /home/git/gitlab',
    },
    reviewFix: "Check that the Ruby and git your self-compiled GitLab runs on carry the fixes GitLab's patch release pages name.",
    safeText: 'no self-managed GitLab install found on this machine (GitLab in Docker or Kubernetes isn\'t checked yet)',
    notCovered: 'Flaws GitLab scores below 9.0 and does not rate Critical; GitLab in Docker or Kubernetes, and GitLab.com and GitLab Dedicated (GitLab patches those itself); other GitLab products (the AI Gateway, GitLab Runner) whose versions are not in these files; a bundled-library flaw GitLab mentions without its own section (no affected versions are stated). A flaw before the window is not named here.',
    fixesFrom: { read: snap.read, window: snap.since, note: 'versionFiles.fixTable: written by scripts/coverage/gitlab-incident.mjs from the coverage snapshot' },
  };
}

function main() {
  const args = process.argv.slice(2);
  const flag = (k) => { const i = args.indexOf(k); if (i < 0) return ''; const v = args[i + 1]; args.splice(i, 2); return v; };
  const kevFile = flag('--kev');
  const snapPath = args[0] ?? join(ROOT, 'test', 'support', 'fixtures', 'coverage-snapshot.json');
  const incPath = args[1] ?? join(ROOT, 'lib', 'incidents', 'gitlab-releases.json');
  const snap = JSON.parse(readFileSync(snapPath, 'utf8'));
  const dir = dirname(incPath);
  // left to another incident only when that one reads GitLab itself (gitlab-2026-10): git-2026-11 names git's
  // CVE-2026-105437 but reads the system's git, never the copy the Linux package bundles, so a GitLab install would go
  // unjudged for it
  const elsewhere = new Set(readdirSync(dir).filter((n) => n.endsWith('.json') && n !== basename(incPath)).map((n) => readFileSync(join(dir, n), 'utf8')).filter((t) => t.includes('/opt/gitlab/')).flatMap((t) => t.match(ID_RE) ?? []));
  const kevRows = kevFile ? JSON.parse(readFileSync(kevFile, 'utf8')).vulnerabilities.map((v) => ({ cve: v.cveID, ...v })) : (snap.kev ?? []);
  const inc = build(snap, { elsewhere, kevRows });
  const out = JSON.stringify(inc, null, 2).replace(/\{\n\s+"cve": [\s\S]*?\n {8}\}/g, (m) => JSON.stringify(JSON.parse(m)));
  writeFileSync(incPath, out + '\n');
  const left = (snap.gitlab ?? []).filter((g) => !READ.test(g.product)).map((g) => `${g.cve} (${g.product})`);
  console.log(`wrote ${incPath}: ${inc.versionFiles.fixTable.fixes.length} flaws; not GitLab CE/EE: ${left.join(', ') || 'none'}`);
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
