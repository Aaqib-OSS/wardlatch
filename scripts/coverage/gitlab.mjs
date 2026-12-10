// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Coverage phase 3c (vendor bulletins, 9 Dec 2026): GitLab's patch releases, read whole for the window. The Atom feed
// (docs.gitlab.com/releases/patch-releases.xml) lists every patch release; each one's page is read, and every CVE the
// page prints must be placed: in a detail section with its "Impacted Versions" line (GitLab's own flaws, and a bundled
// library's flaw GitLab rates itself), or in a sentence naming the GitLab versions a fix was backported to or included in.
// A CVE the parser can't place stops the read. In scope (the rule osv-ghsa and chrome-releases use): CVSS 9.0 or more
// in GitLab's section, GitLab's own table rating it Critical, or in CISA's catalog.
//
// MEASURED 9 Dec 2026: 116 entries in the feed, back to May 2023; 22 in the window; 8 flaws at CVSS 9.0 or more and two
// bundled-library flaws (Ruby CVE-2026-132825, git CVE-2026-105437) that GitLab's table rates Critical.
export const FEED = 'https://docs.gitlab.com/releases/patch-releases.xml';
const CVE = /CVE-\d{4}-\d{4,}/g;
const V = String.raw`\d+\.\d+(?:\.\d+)?`;

// script and style blocks in any case, closing tags with anything before the > too, like </script\t\n bar> (CodeQL on PR #87: `<SCRIPT>` was missed). This
// text is only searched for CVE numbers and versions, never shown or written as HTML.
export const text = (html) => String(html).replace(/<script\b[\s\S]*?<\/script\b[^>]*>/gi, ' ').replace(/<style\b[\s\S]*?<\/style\b[^>]*>/gi, ' ').replace(/<[^>]+>/g, ' ')
  .replace(/&nbsp;/g, ' ').replace(/&rsquo;|&#39;/g, "'").replace(/&lsquo;/g, "'").replace(/&ldquo;|&rdquo;|&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ');

/** The feed → [{ title, url, date }], newest first; throws on an entry without a link or a day. */
export function parseFeed(xml) {
  const out = [];
  for (const m of String(xml).matchAll(/<entry>([\s\S]*?)<\/entry>/g)) {
    const e = m[1];
    const title = text(e.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '').trim();
    const url = e.match(/<link href="([^"]+)"/)?.[1] ?? '';
    const date = (e.match(/<updated>([^<]+)/)?.[1] ?? e.match(/<published>([^<]+)/)?.[1] ?? '').slice(0, 10);
    if (!url || !/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error(`${FEED}: an entry without a link or a day (${title}): not read whole`);
    out.push({ title, url, date });
  }
  return out;
}

/**
 * "GitLab CE/EE: all versions from 18.7 before 18.11.12, 19.0 before 19.0.9, and 19.3 before 19.3.2" → { product,
 * ranges: [{ from, before }] }; "all versions before X" starts at 0. Throws on anything else.
 */
export function parseImpacted(s, where) {
  const m = /^(GitLab[\w /.-]*?):\s*all versions\s+(.*)$/.exec(s.trim());
  if (!m) throw new Error(`${where}: an Impacted Versions line this parser does not read: "${s}"`);
  const parts = m[2].replace(/\.$/, '').split(/,\s*(?:and\s+)?|\s+and\s+/).map((p) => p.trim()).filter(Boolean);
  const ranges = parts.map((p, i) => {
    // "all 19.3 versions": the whole line, with no fix on it (patch-release-gitlab-19-4-2, CVE-2026-84284)
    const whole = /^all (\d+)\.(\d+) versions$/.exec(p);
    if (whole) return { from: `${whole[1]}.${whole[2]}`, before: `${whole[1]}.${Number(whole[2]) + 1}`, wholeLine: true };
    const r = new RegExp(String.raw`^(?:from\s+)?(${V})?\s*before\s+(${V})$`).exec(p);
    if (!r || (!r[1] && i > 0 && !/^before/.test(p))) throw new Error(`${where}: a range this parser does not read: "${p}" in "${s}"`);
    return { from: r[1] ?? '0', before: r[2] };
  });
  return { product: m[1].trim(), ranges };
}

/**
 * One patch release page → { flaws: [{ cve, cvss, critical, product, ranges, title }], mentions: [{ cve, versions }] }.
 * `flaws` come from detail sections; `mentions` from "backported … to (GitLab) versions …" and "included in GitLab
 * versions …" sentences. Every CVE the page prints is in one of them, or this throws.
 */
export function parsePage(html, where) {
  const main = (String(html).match(/<main[\s\S]*<\/main>/) ?? [html])[0];
  const t = text(main);
  const all = new Set(t.match(CVE) ?? []);
  // the table: "CVE-… (vulnerability in ruby ) Critical"
  const tableCritical = new Set([...t.matchAll(/(CVE-\d{4}-\d{4,}) \(vulnerability in [^)]*\) Critical\b/g)].map((m) => m[1]));
  const flaws = new Map();
  // a detail section: from a CVE header to its Impacted Versions line, with no other CVE header between
  const head = /(CVE-\d{4}-\d{4,})(?: - | \(vulnerability in [^)]*\) (?!Critical\b|High\b|Medium\b|Low\b))/g;
  const heads = [...t.matchAll(head)];
  heads.forEach((h, i) => {
    const end = i + 1 < heads.length ? heads[i + 1].index : t.length;
    const body = t.slice(h.index, end);
    const iv = /Impacted Versions: (.*?)(?= CVSS \d| Thanks | This vulnerability | Detecting | Bug fixes | Important notes | We want to thank |$)/.exec(body);
    if (!iv) return; // a header with no Impacted Versions is the table of contents, or a mention placed below
    const cvss = body.match(/CVSS (\d+(?:\.\d+)?)/)?.[1];
    // the line ends at its full stop ("… and 19.5 before 19.5.3. Action required: …"): a version is never followed by
    // ". " so the first digit-full-stop-space ends it
    const line = iv[1].split(/(?<=\d)\.\s/)[0];
    const imp = parseImpacted(line, `${where} ${h[1]}`);
    const title = body.slice(h[0].length, body.indexOf(' GitLab has') > 0 ? body.indexOf(' GitLab has') : 120).trim().slice(0, 140);
    flaws.set(h[1], { cve: h[1], cvss: cvss ? Number(cvss) : null, critical: (cvss ? Number(cvss) >= 9 : false) || tableCritical.has(h[1]), product: imp.product, ranges: imp.ranges, title });
  });
  const mentions = [];
  // "Git ( CVE-2026-105437 ): backported to GitLab versions 19.2.11, … (previously included in 19.5.4, …)";
  // "we backported the fix for CVE-2026-132825 and … to versions 19.3.10, …"; "remediated CVE-…, …, all of which are
  // included in GitLab versions 19.6.2, …"
  // Linear by construction (no nested repetition): find the phrase and the list of versions after it with one character
  // class, then take the CVEs of the same sentence, back to the last full stop that does not end a version number.
  for (const m of t.matchAll(/(?:backported to (?:GitLab )?versions|to versions|included in GitLab versions) ([0-9][0-9., and]*)/g)) {
    const versions = m[1].match(new RegExp(V, 'g')) ?? [];
    if (!versions.length) continue;
    let start = m.index;
    while (start > 0 && !(t[start] === ' ' && t[start - 1] === '.' && !/\d/.test(t[start - 2] ?? ''))) start--;
    for (const cve of new Set(t.slice(start, m.index).match(CVE) ?? [])) mentions.push({ cve, versions });
  }
  const placed = new Set([...flaws.keys(), ...mentions.map((x) => x.cve)]);
  const unplaced = [...all].filter((c) => !placed.has(c));
  if (unplaced.length) throw new Error(`${where}: ${unplaced.length} CVE(s) not in a detail section or a backport sentence (${unplaced.slice(0, 5).join(', ')}): not read`);
  return { flaws: [...flaws.values()], mentions };
}

/** The window's pages → the in-scope flaws, each with its ranges and every backport GitLab later named for it. */
export function itemsOf(pages, kev = new Set()) {
  const by = new Map(), back = new Map();
  // oldest first, so a flaw's first page sets its day
  for (const p of [...pages].sort((a, b) => a.date.localeCompare(b.date))) {
    for (const f of p.flaws) {
      const was = by.get(f.cve);
      if (!was) by.set(f.cve, { ...f, date: p.date, posts: [p.url] });
      else { was.critical ||= f.critical; if (!was.posts.includes(p.url)) was.posts.push(p.url); }
    }
    for (const m of p.mentions) back.set(m.cve, [...new Set([...(back.get(m.cve) ?? []), ...m.versions])]);
  }
  const items = [];
  for (const f of by.values()) {
    if (!f.critical && !kev.has(f.cve)) continue;
    // a backport is a fix on its line; one already at or below the range's end on that line adds nothing
    items.push({ ...f, backports: (back.get(f.cve) ?? []).sort(), ...(kev.has(f.cve) ? { kev: true } : {}) });
  }
  // a CVE only ever mentioned (no detail section) has no ranges: in scope only if CISA lists it, and then the read
  // cannot judge it, which stops the read rather than dropping it
  for (const cve of back.keys()) if (!by.has(cve) && kev.has(cve)) throw new Error(`${cve}: in CISA's catalog, and GitLab's pages give it no Impacted Versions: not read`);
  return items.sort((a, b) => a.cve.localeCompare(b.cve, undefined, { numeric: true }));
}
