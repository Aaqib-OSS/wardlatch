// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Coverage phase 3c (vendor bulletins, 9 Dec 2026): Google's Chrome Releases blog, read whole for the window. Every post
// is read; the desktop ones (Stable, Extended Stable and Early Stable "Update for Desktop") are parsed, and every CVE a
// desktop post prints must be placed in a severity row ("Critical CVE-…") or an in-the-wild sentence, or the read stops:
// a CVE the parser could not place would otherwise drop out of scope unseen. In scope (the same rule as osv-ghsa, 9 Dec
// 2026): rated Critical by Google, exploited in the wild by Google's own words, or in CISA's catalog.
//
// MEASURED 9 Dec 2026: the feed answers 25 posts a page whatever max-results asks, newest first; 371 posts in the window,
// 39 desktop Stable/Extended Stable posts, 164 Critical CVEs and 3 in the wild, each desktop post naming one release line.
export const FEED = 'https://chromereleases.googleblog.com/feeds/posts/default';
export const PAGE = 25;
const DESKTOP = /^(Stable Channel|Extended Stable|Early Stable) Update for Desktop$/;
const CVE = /CVE-\d{4}-\d{4,}/g;
const BUILD = /\b(\d{2,3})\.0\.(\d{4})\.(\d+)((?:\/\.\d+)*)/g;

// &amp; is decoded last, so "&amp;#39;" stays the text "&#39;" (CodeQL on PR #86: decoding it first unescaped twice)
export const text = (html) => String(html).replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&#39;|&rsquo;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ');
const num = (v) => v.split('.').map(Number);
const cmp = (a, b) => { const x = num(a), y = num(b); for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d; } return 0; };

/** One feed entry → null (not a desktop post) or { channel, date, url, line, builds, flaws: [{ cve, severity, itw }] }. */
export function parsePost(e) {
  const title = e.title?.$t ?? e.title ?? '';
  const m = DESKTOP.exec(title.trim());
  if (!m) return null;
  const date = String(e.published?.$t ?? e.published ?? '').slice(0, 10);
  const url = (e.link ?? []).find?.((l) => l.rel === 'alternate')?.href ?? e.url ?? '';
  const t = text(e.content?.$t ?? e.content ?? '');
  const builds = new Set();
  for (const b of t.matchAll(BUILD)) {
    const base = `${b[1]}.0.${b[2]}`;
    builds.add(`${base}.${b[3]}`);
    for (const alt of b[4].split('/.').filter(Boolean)) builds.add(`${base}.${alt}`);
  }
  const lines = new Set([...builds].map((v) => v.split('.')[0]));
  if (lines.size !== 1) throw new Error(`${url || title} (${date}): names ${lines.size} release lines (${[...lines].join(', ')}), not one: not read`);
  const flaws = new Map();
  for (const r of t.matchAll(/\b(Critical|High|Medium|Low)\s+(CVE-\d{4}-\d{4,})/g)) flaws.set(r[2], { cve: r[2], severity: r[1], itw: false });
  for (const r of t.matchAll(/exploit for (CVE-\d{4}-\d{4,}) exists in the wild/gi)) flaws.set(r[1], { ...(flaws.get(r[1]) ?? { cve: r[1], severity: '' }), itw: true });
  const unplaced = [...new Set(t.match(CVE) ?? [])].filter((c) => !flaws.has(c));
  if (unplaced.length) throw new Error(`${url || title} (${date}): ${unplaced.length} CVE(s) not in a severity row or an in-the-wild sentence (${unplaced.slice(0, 5).join(', ')}): not read`);
  return { channel: m[1], date, url, line: [...lines][0], builds: [...builds].sort(cmp), flaws: [...flaws.values()] };
}

/**
 * The whole feed back to `since`: pages until a page's oldest post is before it. Posts must come newest first and every
 * page but the last must be full, or the read stops. → { total, read, inWindow, desktop, items, releases }.
 */
export async function readChrome(getJson, since, { kev = new Set() } = {}) {
  const entries = [];
  let total = null, prev = '9999';
  for (let start = 1; ; start += PAGE) {
    const j = await getJson(`${FEED}?alt=json&max-results=${PAGE}&start-index=${start}`);
    const t = Number(j.feed?.['openSearch$totalResults']?.$t);
    if (!Number.isInteger(t)) throw new Error(`${FEED}: no total in the page at ${start}: not read whole`);
    total ??= t;
    const page = j.feed.entry ?? [];
    for (const e of page) {
      const p = e.published?.$t ?? '';
      if (!p || p > prev) throw new Error(`${FEED}: posts out of order at ${start} (${p} after ${prev}): not read whole`);
      prev = p;
    }
    entries.push(...page);
    if (!page.length || prev.slice(0, 10) < since) break;
    if (page.length !== PAGE) throw new Error(`${FEED}: a short page (${page.length}) at ${start} before the window's start: not read whole`);
  }
  const inWindow = entries.filter((e) => e.published.$t.slice(0, 10) >= since);
  const desktop = inWindow.map(parsePost).filter(Boolean);
  return { total, read: entries.length, oldest: prev.slice(0, 10), inWindow: inWindow.length, desktop: desktop.length, ...itemsOf(desktop, kev) };
}

/** Parsed desktop posts → the in-scope flaws, one per CVE with its first fixed build per line, and every build seen. */
export function itemsOf(posts, kev = new Set()) {
  const by = new Map();
  const rank = { Critical: 4, High: 3, Medium: 2, Low: 1, '': 0 };
  for (const p of posts) for (const f of p.flaws) {
    if (f.severity !== 'Critical' && !f.itw && !kev.has(f.cve)) continue;
    const it = by.get(f.cve) ?? { cve: f.cve, severity: '', itw: false, fixed: {}, date: p.date, posts: [] };
    if (rank[f.severity] > rank[it.severity]) it.severity = f.severity;
    it.itw ||= f.itw;
    const first = p.builds[0];
    if (!it.fixed[p.line] || cmp(first, it.fixed[p.line]) < 0) it.fixed[p.line] = first;
    if (p.date < it.date) it.date = p.date;
    if (!it.posts.includes(p.url)) it.posts.push(p.url);
    by.set(f.cve, it);
  }
  const releases = [];
  for (const p of posts) for (const v of p.builds) releases.push({ v, date: p.date, channel: p.channel });
  releases.sort((a, b) => cmp(a.v, b.v) || a.date.localeCompare(b.date));
  return { items: [...by.values()].sort((a, b) => a.cve.localeCompare(b.cve, undefined, { numeric: true })), releases };
}
