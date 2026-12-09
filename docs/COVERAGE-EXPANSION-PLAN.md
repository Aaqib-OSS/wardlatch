# Coverage expansion plan (9 Dec 2026)

A PROPOSAL, not yet the protocol. The owner asked (9 Dec 2026): scan every CVE that affects Linux and macOS, have
patches where none exist, make Wardlatch know them, and go past CVEs. His choices: Linux "exploited + high-impact"
first; patches "all three" (detect and point to the fix, write upstream fixes, Wardlatch applies fixes); and all four
sources beyond CVEs (GitHub advisories, malicious packages, vendor bulletins, deciding the 457 declines).
Each phase below becomes a source in [COVERAGE-PROTOCOL.md](COVERAGE-PROTOCOL.md) with its own "whole means" rule,
a reader in `scripts/coverage/refresh.mjs`, and planted failures in `test/coverage-protocol.test.mjs`, the same way
the three current sources are held.

## Where things stand (measured 9 Dec 2026, 00:01Z)

Fresh refresh + check on main (dde22e5), window from 2026-06-09: **NO GAPS, from a complete read of apple-macos
(27 Mac releases, 1,838 entries), cisa-kev (1,815 of 1,815 rows; 201 in the window) and cert-vu (80 notes).**
1,055 items; 480 in a covered class; **23 named in an incident (Wardlatch can say EXPOSED); 457 declined**
(40 marked as candidates). Two declines are stale and should be removed: CVE-2026-42271, CVE-2026-50751.

So "no gaps" today means every item has a decision, not that Wardlatch detects it. And Linux has no source at all:
the protocol says so ("Not read at all: Linux distributions' security trackers, GitHub's advisory database, and the
vendors behind the other incidents").

## The Linux measurement

OSV.dev publishes one complete archive per ecosystem, refreshed daily; each can be read whole (every record in the
zip), which is what the protocol requires. Sizes on 8 Dec 2026: Linux kernel 64 MB, Debian 91 MB, PyPI 39 MB,
npm 224 MB, Ubuntu 963 MB.

The Linux kernel archive, window from 2026-06-09: **8,949 records** (31 withdrawn). **2 are in CISA's catalog**,
CVE-2026-53266 and CVE-2026-53362, both already declined here as candidates. The kernel's own records are commit
messages and almost never state an impact: a keyword pass finds "privilege escalation" in 16, sandbox/container
escape in 4, and memory-corruption words in 1,260 (most of them not reachable by an attacker). **So "high-impact"
cannot come from the kernel's text; it needs a severity from elsewhere.** Options, for the owner:

- **L1 (recommended).** Ubuntu's priority per CVE (`high`/`critical`), from OSV's Ubuntu archive. Whole-readable, but
  963 MB per refresh.
- **L2.** NVD's CVSS (base score >= 7.0, attack vector local or network). Needs ~9,000 NVD API calls per refresh
  (rate-limited, slow), and NVD lags the kernel by weeks.
- **L3.** Debian's urgency, from Debian's own tracker JSON (one file, whole-readable). Debian marks most kernel CVEs
  `unimportant`/`not yet assigned`, so it under-selects.

## Phases

**Status (9 Dec 2026, branch `feat/linux-coverage-2026-12-09`):** phase 1 built: the `osv-ubuntu` source (79,819
records read whole; 2,047 in scope), the `linux-kernel` incident (2,044 CVEs, 8 releases, 191 kernel packages) and
`ubuntu-packages` (3 CVEs); the coverage check reads NO GAPS from all four sources, and fails with 2,042 gaps with
the kernel data removed (the control). The two exploited kernel CVEs of D3 are named now, and their declines removed.
Not yet run on a real Ubuntu machine: the containers available had Debian (UNKNOWN, as designed). Phases 2 to 5 are
next.

1. **Linux (exploited + high-impact).** A source `osv-linux`: every kernel record in the window; in scope if KEV-listed
   (`exploited`) or rated high/critical by the severity source the owner picks (L1-L3). Each in-scope item is named
   or declined, as today. Then the distributions' packages that run on a desktop or developer machine (OpenSSL,
   glibc, sudo, polkit, OpenSSH, systemd), by the same rule, from Debian/Ubuntu.
2. **Turn the real declines into detections.** The 40 candidates first (including the 2 exploited kernel CVEs, the
   7 kernel and 3 V8 candidates of D3), then D1 (252 Apple fixes rolled into `macos-2026-11`'s REVIEW).
   Each becomes an incident that says EXPOSED and names the exact update.
3. **Beyond CVEs.** `osv-malicious` (MAL- records in npm and PyPI: typosquats and hijacked packages, most with no CVE),
   `github-advisories` (GHSA records in npm and PyPI), and vendor bulletins read whole (Chrome releases, Microsoft's
   update guide, Git, GitLab), each with its own "whole means".
4. **Upstream fixes.** For open-source items with no fix released (D6 lists one already: libarchive CVE-2026-45110),
   write the patch and offer it to the project. **Each submission is public: each needs the owner's yes**, and goes
   through the project's own security process (private report first where they have one), never a public PR that
   discloses an unfixed flaw.
5. **Wardlatch applies fixes. A change to Wardlatch's promise; the owner decides before any code.** Today Wardlatch is
   read-only by design (README, SECURITY.md, GOVERNANCE.md; the one write is `--notebook`, opt-in). Applying fixes
   means running package managers with privileges on the user's machine. Proposal: a separate, opt-in command
   (`wardlatch fix`) that prints the exact commands first and runs them only after the person confirms each one,
   never as part of a scan; the scan stays read-only, and the never-a-false-SAFE rule applies to "fixed" (a fix is
   only reported done after a re-scan reads SAFE). `fix-macos.sh` is the precedent.

## Cost and order

Phases 1-3 add network reads only to the maintainer's refresh step and the daily sweep (CI), never to Wardlatch
itself. The daily sweep's runner downloads ~1.4 GB if Ubuntu is used (L1). Expect each phase's first run to produce
many gaps; the sweep files one issue each, so a new source should land with its first triage done in the same PR,
or the issue list floods (the 37 coverage-gap issues of 7-8 Dec are the warning).

## Owner decisions (9 Dec 2026)

- **L1 chosen** ("go with it"): Linux kernel items are in scope when KEV-listed or rated `high`/`critical` by Ubuntu's
  priority, read whole from OSV's Ubuntu archive.
- **Phase 5 approved** ("yes to wardlatch fix"): a separate, opt-in `wardlatch fix` that prints each command and runs
  it only after the person confirms it; scans stay read-only; "fixed" only after a re-scan reads SAFE. README,
  SECURITY.md and GOVERNANCE.md change in the same PR that adds it, so the promise is never out of step with the code.
