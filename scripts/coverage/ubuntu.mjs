// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Ubuntu's CVE records, as OSV publishes them (osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip), read for the
// coverage protocol's `osv-ubuntu` source (docs/COVERAGE-PROTOCOL.md) and for the data of the linux-kernel and
// ubuntu-packages incidents (scripts/coverage/ubuntu-data.mjs). One scope for both, so the incidents name exactly the
// items the coverage check counts. Maintainer's tooling only: Wardlatch never reads the archive.
//
// The scope (owner, 9 Dec 2026, choice L1 in docs/COVERAGE-EXPANSION-PLAN.md): a record published in the window whose
// affected packages include the Linux kernel or a package of DESKTOP, and that Ubuntu rates `high` or `critical` (its
// own priority, severity type "Ubuntu"), or whose CVE is in CISA's KEV catalog, or (owner, 13 Dec 2026) a kernel flaw
// with a public exploit, named in PUBLIC_EXPLOIT, whatever Ubuntu's priority.

/** Kernel source packages: linux and linux-<flavour>[-<version>], not linux-firmware (firmware blobs, not the kernel). */
export const isKernel = (name) => /^linux(-|$)/.test(String(name)) && name !== 'linux-firmware';
/** The packages that run on a desktop or developer machine (plan phase 1), by Ubuntu source package name. */
export const DESKTOP = /^(openssl|openssl3|gnutls28|glibc|sudo|policykit-1|polkit|openssh|systemd|curl|git|python3\.\d+|libarchive|nss|ca-certificates|libxml2|expat|zlib|xz-utils|bash|ffmpeg|firefox|thunderbird|ghostscript|cups)$/;
/** A standard Ubuntu release's ecosystem ("Ubuntu:24.04:LTS", "Ubuntu:25.10"); Pro, FIPS, Realtime and the like are not. */
export const STANDARD = /^Ubuntu:(\d\d\.\d\d)(?::LTS)?$/;
export const PRIORITIES = ['high', 'critical'];

export const priorityOf = (r) => ((r.severity ?? []).find((s) => s?.type === 'Ubuntu') ?? {}).score ?? 'none';
/** The CVE a record is about: its upstream CVE, else its own id (an Ubuntu-only record). */
export const cveOf = (r) => (r.upstream ?? []).find((u) => /^CVE-\d{4}-\d{4,}$/.test(u)) ?? r.id;
const names = (r) => [...new Set((r.affected ?? []).map((a) => a?.package?.name).filter(Boolean))].sort();

/**
 * Records kept in scope however old, by name, each with the reason (11 Dec 2026). CVE-2026-43284, "Dirty Frag": a
 * kernel local root disclosed 7-8 May 2026, before the window opened (9 Jun), with exploit code public (CISA's SSVC:
 * poc) and not in CISA's catalog, so neither the window nor kevWindow keeps it. Claude Desktop's Cowork VM shipped it
 * (GHSA-v234-4jrq-mgg6). Every standard Ubuntu kernel without its fix already reads EXPOSED or REVIEW through later
 * fixes (test/dirty-frag-2026-05.test.mjs proves it on the data); this puts its own record, and its name, in the data.
 */
export const BEFORE_WINDOW = new Map([
  ['CVE-2026-43284', 'Dirty Frag (xfrm ESP in-place decrypt): public exploit, disclosed before the window opened'],
]);

/**
 * Kernel flaws kept in scope whatever Ubuntu's priority, because exploit code for them is public (owner, 13 Dec 2026:
 * "keep an Ubuntu kernel CVE with a public exploit or a KEV listing, whatever its priority"; KEV is already kept by
 * `kev`). Ubuntu's records carry no exploit marker, and CISA's per-CVE enrichment (cisagov/vulnrichment, SSVC
 * "Exploitation: poc") had no file for CVE-2026-143204 on 13 Dec, so each entry is named here with its source.
 * docs/COVERAGE-PROTOCOL.md says when to add one. Applies to kernel records only; a package flaw keeps the old rule.
 */
export const PUBLIC_EXPLOIT = new Map([
  ['CVE-2026-143204', 'Use-After-Rebirth (tcp ehash/lhash2): exploit code published for root on Ubuntu 26.04; Ubuntu rates it medium (thehackernews.com/2026/12/two-new-linux-tcpip-bugs-give-low.html)'],
  ['CVE-2026-43284', 'Dirty Frag (xfrm ESP in-place decrypt): public exploit, CISA SSVC Exploitation: poc (cisagov/vulnrichment)'],
]);

/** The record's place in the scope → null when out of it, else { cve, priority, kev, kernel, packages, published }. */
export function scopeOf(r, { since, kev, kevWindow = new Set() }) {
  if (!r || typeof r.id !== 'string') throw new Error('an Ubuntu record without an id');
  // one record per CVE: Ubuntu's security notices (USN-, LSN-) list many CVEs each and are not items
  if (!/^UBUNTU-CVE-/.test(r.id)) return null;
  const published = String(r.published ?? '').slice(0, 10);
  // a CVE CISA added in the window is in scope however old Ubuntu's record is (phase 2, 9 Dec 2026: CVE-2022-0995 was
  // added on 26 Aug 2026, and its record dates from 2022, so the window alone left the exploited flaw out)
  if (!published || (published < since && !kevWindow.has(cveOf(r)) && !BEFORE_WINDOW.has(cveOf(r)))) return null;
  const pkgs = names(r);
  const kernel = pkgs.some(isKernel);
  const desktop = pkgs.filter((n) => DESKTOP.test(n));
  if (!kernel && !desktop.length) return null;
  const cve = cveOf(r), priority = priorityOf(r), isKev = kev.has(cve);
  if (!PRIORITIES.includes(priority) && !isKev && !(kernel && PUBLIC_EXPLOIT.has(cve))) return null;
  return { cve, priority, kev: isKev, kernel, packages: (kernel ? ['linux', ...desktop] : desktop).slice(0, 6), published };
}

/** The fixed versions a record's affected entry gives (none: no fix released for that package in that release). */
export const fixedOf = (a) => (a.ranges ?? []).flatMap((x) => x.events ?? []).filter((e) => e.fixed).map((e) => e.fixed);
/** The release codename an entry's purl names ("…&distro=noble"), or ''. */
export const codenameOf = (a) => (String(a?.package?.purl ?? '').match(/[?&]distro=([a-z]+)(?:&|$)/) ?? [])[1] ?? '';

/** A list of indices as a bitset, base64 (bit i of byte i>>3, low bit first). lib/ubuntu.mjs `has` reads it. */
export function bits(indices, size) {
  const b = Buffer.alloc(Math.ceil(size / 8));
  for (const i of indices) b[i >> 3] |= 1 << (i & 7);
  return b.toString('base64');
}
