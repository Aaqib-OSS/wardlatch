# Coverage protocol

How Wardlatch makes sure it has not missed an incident it should carry. This is a mechanism, not a promise: the rule
below is a test (`test/coverage-protocol.test.mjs`) and a command (`node scripts/coverage/check.mjs`), and either
fails when an item is neither named nor declined.

## Why this exists

On 16 Nov 2026 the owner saw posts about CVE-2026-65339, an Apple "Audio" flaw ("An app may be able to leak sensitive
user information"), fixed in macOS Tahoe 26.6.2 on 17 Aug 2026 and Sequoia 15.8 on 14 Sep 2026. Wardlatch named it
nowhere, three months after the fix, although `macos-2026-11` had read the very index that lists both releases
(13 Nov 2026). Three things let it through, and they are the pattern behind earlier misses too:

1. **Intake was event-driven.** Incidents came from the owner's screenshots of posts, from the news of the week, and
   from a look at CISA's catalog over the last few weeks ("Other KEV entries since 10 Oct 2026", research of
   13 Nov 2026). No source was ever read whole, item by item, for a window of months. A flaw fixed before the window
   and never in the news was never looked at.
2. **The macOS check filtered by KEV.** `macos-2026-11` names a CVE only when CISA lists it. Every other Apple fix is
   folded into one unnamed REVIEW line ("below the line's latest release"). That is a sound verdict rule, but it
   meant 252 Apple fixes in the owner's classes over six months were in no list anyone could see.
3. **"We checked" was never tied to a complete read.** Each sweep said what it found, not which source it read whole
   and which it did not, so an empty answer looked like a clean one. This is the same failure the project fixed in
   Wardlatch's own output in 0.1.9 ("every safe names what it checked"), and the one the 10 Nov 2026 pattern note
   names: a confident negative from an incomplete scan.

## Sources

Each source is read whole for the window, or the check says INCOMPLETE and fails.

| Source | What is read | Whole means |
|---|---|---|
| `apple-macos` | Apple's security releases index, [support.apple.com/en-us/100100](https://support.apple.com/en-us/100100), and the notes page of every release it lists in the window that runs on a Mac: macOS, and every product whose "Available for" column names macOS (Safari, Xcode, Mac apps; from 17 Nov 2026, [PATTERNS.md](PATTERNS.md) P4) | the index reaches back past the window's start; every Mac row in the window has its page read (or Apple's own "no published CVE entries"); every other row in the window is recorded as skipped with its column, the read and skipped rows add up to the window, and no skipped row names macOS; every CVE number on each page is placed in an entry (`parseNotes` throws otherwise); every entry has its Impact line |
| `cisa-kev` | CISA's [Known Exploited Vulnerabilities feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), every row added in the window | the feed's own `count` equals the rows read; the rows kept equal the rows in the window |
| `cert-vu` | CERT/CC's vulnerability notes, through the VINCE API's monthly listings ([kb.cert.org/vuls/api/YYYY/MM/](https://kb.cert.org/vuls/api/2026/11/)), every month in the window; for each note in the `equivalence` class, its vulnerability rows and its vendors (added 16 Nov 2026) | every month in the window was listed; the notes kept equal the notes in the class; each kept note's rows and vendors were read, so a CVE printed only in a vendor's addendum or a reference is an item |
| `osv-ubuntu` | Ubuntu's CVE records, from OSV's archive [Ubuntu/all.zip](https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip) (about 1 GB; added 9 Dec 2026, owner's choice L1 in [COVERAGE-EXPANSION-PLAN.md](COVERAGE-EXPANSION-PLAN.md)): every `UBUNTU-CVE-` record published in the window whose packages include the Linux kernel or a desktop or developer package (`DESKTOP` in `scripts/coverage/ubuntu.mjs`), and that Ubuntu rates `high` or `critical` or CISA lists, or, for the kernel, whose exploit code is public (`PUBLIC_EXPLOIT` in `scripts/coverage/ubuntu.mjs`, owner 13 Dec 2026, whatever Ubuntu's priority) | every entry of the archive was inflated to the size its directory gives and parsed as a record, and the archive's own entry count equals the records read (`scripts/coverage/zip.mjs` refuses a cut archive, a count that does not match, and ZIP64 markers without a ZIP64 record); the records kept equal the records in scope. Ubuntu's notices (`USN-`, `LSN-`) list many CVEs each and are not items |
| `osv-malicious` | OSV's archives for npm and PyPI ([npm/all.zip](https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip), [PyPI/all.zip](https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip); added 9 Dec 2026, phase 3): every `MAL-` record (OpenSSF's malicious packages) published since 1 Jan 2026 (`MALICIOUS_FLOOR`, or the window's start if earlier): a package that was malware stays malware, so this list does not roll with the window and never drops a name (owner, 13 Dec 2026) | both archives read to their end as `osv-ubuntu`'s is; the records kept equal the `MAL-` records since that start, per archive |
| `osv-ghsa` | The same two archives, in the same pass: every GitHub advisory (`GHSA-`) published in the window, not withdrawn, that GitHub rates `CRITICAL` or whose CVE CISA lists (the owner's choice, 9 Dec 2026; high and lower are a dependency audit, left to `npm audit` and `pip-audit`). An advisory is named by its GHSA id or one of its CVE numbers | both archives read to their end; the advisories kept equal the advisories in scope, per archive |
| `chrome-releases` | Google's [Chrome Releases blog](https://chromereleases.googleblog.com/), through its feed, every post in the window (added 9 Dec 2026, phase 3c); the desktop posts (Stable, Extended Stable, Early Stable "Update for Desktop") are parsed, and every flaw Google rates `Critical`, says is exploited in the wild, or CISA lists is in scope, with its first fixed build on each release line | the feed is paged back past the window's start, newest first (a post out of order stops the read), and every page before the window's start is full; every CVE a desktop post prints is placed in a severity row or an in-the-wild sentence, and each desktop post names one release line (`parsePost` throws otherwise); the flaws kept equal the flaws in scope |
| `gitlab-releases` | GitLab's patch releases, through the feed [docs.gitlab.com/releases/patch-releases.xml](https://docs.gitlab.com/releases/patch-releases.xml), and every release page in the window (added 9 Dec 2026, phase 3c): every flaw GitLab scores CVSS 9.0 or more in its section, rates Critical in its own table (a bundled library's flaw), or CISA lists, with GitLab's Impacted Versions and every later backport the pages name | the feed reaches back past the window's start; every page the feed lists in the window was read; every CVE a page prints is placed in a detail section with an Impacted Versions line GitLab's own forms describe, or in a sentence naming the versions a fix was backported to or included in (`parsePage` and `parseImpacted` throw otherwise; a CVE CISA lists that GitLab only mentions stops the read); the flaws kept equal the flaws in scope |

Read and not covered, by name: Apple's iOS, iPadOS, watchOS, tvOS, visionOS and other rows in the same index whose
"Available for" column names no Mac (Wardlatch runs on the Mac and reads no other Apple device; each is in the
snapshot's `skipped` list, with its column; Safari and Xcode were in this list until 17 Nov 2026, and Xcode 27.2's
fixes were missed because of it; incidents that also affect them say so in
their output, as `apple-audio-2026-08` does); and CERT/CC's notes outside the `equivalence` class, which are listed
and counted but not in scope (77 of the 85 notes from May to 16 Nov 2026; the owner's other classes are not applied to
them); and Ubuntu's records outside the kernel and the desktop packages, or below `high`, not in CISA's catalog and (for the kernel) not named in `PUBLIC_EXPLOIT`,
which are parsed (the archive is read whole) but not in scope; GitHub's npm and PyPI advisories rated high or lower
and not in CISA's catalog; and Google's Chrome flaws rated high or lower and not exploited, and its ChromeOS, Android
and iOS posts; and GitLab's flaws below CVSS 9.0 that its table does not rate Critical. Not read at all: other Linux
distributions' security trackers (Debian, Fedora, Alpine beyond `sshole-2026-11`'s own data), GitHub's advisories for
other ecosystems, and the vendors behind the other incidents (Microsoft, and the rest; phase 3 continues with them).
Git's own advisories were measured on 9 Dec 2026 (one in the window, rated high) and are not a source yet. Adding one is adding a source here and to
`scripts/coverage/refresh.mjs`, with its own "whole means" rule.

## Classes

An Apple entry is in scope when its Impact line matches one of these (`CLASSES` in `scripts/coverage/check.mjs`); the
owner's list of 16 Nov 2026, plus privilege escalation and anything Apple says may have been exploited:

- `privacy`: permission, TCC and privacy bypass ("sensitive user data", "Privacy preferences", "without permission",
  contacts, location, microphone, camera, fingerprinting);
- `sandbox`: sandbox escape;
- `code-signing`: Gatekeeper and code-signing bypass;
- `trust`: certificates, trust, TLS, impersonation and spoofing;
- `privilege`: root, kernel or elevated privileges, and writing protected parts of the file system;
- `exploited`: Apple's "Apple is aware of a report that this issue may have been exploited";
- `equivalence` (16 Nov 2026, [docs/PATTERN-IDENTITY-EQUIVALENCE.md](PATTERN-IDENTITY-EQUIVALENCE.md)): **name or
  path folding**, a check that compares one notion of a name or a path while the system resolves another: case and
  Unicode forms of a file name (APFS, HFS+), "case-insensitive", "normalization", path handling and links, name
  constraints. Matched on Apple's Impact **or Description** line (`EQUIVALENCE` and `APPLE_FOLDING` in
  `scripts/coverage/check.mjs`), and on a CERT/CC note's title and text. Every CVE number an in-class CERT/CC note
  prints is an item; a note with none is one item keyed by its VU number;
- `identity` (16 Nov 2026): **an impersonated or forged caller or authority**, matched on the Impact **and** the
  Description line: "impersonate", "spoof", "forged", or Apple's "logic issue ... improved checks" together with
  permission, TCC, privacy or an authorization. The snapshot keeps every entry's Description line; one without it is
  INCOMPLETE, since this class and `equivalence` would then match nothing there.

The two classes are distinct; one CVE may be in both. An item is one CVE (or one VU note, or one Apple entry without
a CVE), so the totals the check prints count it once whatever its classes.

Every declined entry says where the flawed code runs, `runsOn`: `server` (a server, an appliance, a hosted service),
`client` (the machine a person uses: an app, an agent, a desktop, the OS), `both`, or `unknown`. A decline without
it fails the check. PR #37 declined ScreenConnect's client flaw (CVE-2026-84869) as a "self-hosted server"; the
re-read of 16 Nov 2026 named it (`screenconnect-2026-09`) and marked the client-side declines Wardlatch could see as
candidates.

Every row CISA adds to its catalog in the window is in scope as `exploited`, whatever the product.

Every Ubuntu record in scope (the `osv-ubuntu` row above) is in class `linux`, and also `exploited` when CISA lists
its CVE. They are named by two incidents that `scripts/coverage/ubuntu-data.mjs` writes from the same archive and the
same snapshot, so they name exactly the items in scope: `linux-kernel` (the running kernel, from
`/proc/version_signature`, against Ubuntu's fixed version for its kernel package) and `ubuntu-packages` (the installed
packages, from dpkg's database). Ubuntu publishes records in scope most days, so the daily sweep files the gaps that
only Ubuntu's records hold, and CISA does not list, as **one** issue, `Coverage gap: osv-ubuntu (N items, linux)`,
settled by running the refresh and the data step again (`scripts/coverage/gap-issues.mjs` `ubuntuOnly`). A gap CISA
lists still gets its own issue. A record published before the window is in scope when CISA added its CVE in the window,
or when `BEFORE_WINDOW` in `scripts/coverage/ubuntu.mjs` names it, each with its reason (11 Dec 2026: CVE-2026-43284,
Dirty Frag, a kernel local root with public exploit code, disclosed in May and not in CISA's catalog).

Phase 3 (9 Dec 2026): every `MAL-` record in scope is in class `malicious`, named by `malicious-packages`; every
GitHub advisory in scope is in class `dependency` (and `exploited` when CISA lists it), named by `ghsa-critical`
unless another incident already names it; every Chrome flaw in scope is in class `browser` (and `exploited` when Google
says so or CISA lists it), named by `chrome-releases` unless another incident that reads Chrome already names it (`chrome-2026-11`); every
GitLab flaw in scope is in class `server` (and `exploited` when CISA lists it), named by `gitlab-releases` unless
another incident that reads GitLab already names it (`gitlab-2026-10`), and a flaw in another GitLab product (the AI
Gateway) is declined, since no file Wardlatch reads gives its version. All four incidents are written from the snapshot
by scripts (`malicious-incident.mjs`, `ghsa-incident.mjs`, `chrome-incident.mjs`, `gitlab-incident.mjs`), so after a
refresh they name exactly the items in scope.

## What "covered" means

An item in scope is covered in exactly one of two ways:

- **named**: its CVE number appears in an incident file in `lib/incidents/`, so a check can say EXPOSED for it; or
- **declined**: an entry in `scripts/coverage/declined.json` with its key (the CVE, or for an Apple entry printed
  without a number, `apple:<release>:<component>:<place>`), a one-line reason of 12 to 240 characters, and a
  `reviewBy` date. A decline past its date fails the check: a decline is a decision with a date, not a place to
  leave things. `candidate: true` marks one that should probably become an incident.

Anything in neither is a GAP, and the check fails. Being rolled up in an unnamed REVIEW line is not covered.

### Where a fix leaves a marker, probe for the marker (13 Dec 2026)

Before writing a version range for a new incident, ask: **does the fix change something Wardlatch can observe
offline, in the bytes of a file or in how a program answers, without sending anything anywhere?** If it does, the
check reads that marker, with a control that shows the probe can tell fixed from unfixed, and the version range
becomes the fallback. A version number lies wherever a vendor patches in place (Apple's builds of OpenSSL, LibreSSL,
Python and curl), backports a fix without moving the number (distributions), or bundles a library inside another
program (Node.js's zlib, SQLite and llhttp). Checks that work this way: `brotli-2026-10` reads the decoder's own
bytes for the error name the fix added (macOS's own copies too, in its shared library cache, since 14 Dec 2026), the
Python check of 1.0.1 asks each Python how it behaves, and `git-2026-11` reads Apple's git for the messages two of its
fixes add (14 Dec 2026). An incident
that uses a range where a marker exists says why in its file (for example: the fix leaves nothing observable offline).

### Digests of what was read (13 Dec 2026)

Each source records what it read, so "a complete read" is checkable and not only our word. The OSV archives record
`recordsSha256` (every record's bytes). The five sources read as pages or feeds (`apple-macos`, `cisa-kev`,
`cert-vu`, `chrome-releases`, `gitlab-releases`) record `bodies`, the number of pages and feeds fetched, and
`readSha256`, the sha256 over every URL fetched with the sha256 of its body, in read order
(`scripts/coverage/digest.mjs`). A snapshot without them is INCOMPLETE. One changed byte, a page left out, or the same
pages in another order gives another digest (`test/digest-2026-12-13.test.mjs`).

## The rule about "no gaps"

**"No gaps found" is only valid from a complete scan that names every source it read.** The check prints each source
with its own counts (index rows and how far back they reach; catalog version and rows read of rows listed) before
any verdict, and prints `NO GAPS, from a complete read of: …` only when every source in the table above was read
whole and the snapshot is at most 31 days old. Otherwise it prints `INCOMPLETE` with the reason and fails, even if it
found no gap. The same holds for a person: a sweep that reports "nothing missing" names its sources and window in the
same sentence, or it is reported as incomplete.

## Cadence

- **Weekly, and before every release:** `node scripts/coverage/refresh.mjs` (the only step that uses the network),
  then `node scripts/coverage/check.mjs`. Every new gap is triaged the same week: an incident, or a decline with a
  reason. `node scripts/kev-snapshot.mjs` re-copies the incidents' KEV rows from the same feed (docs/RELEASING.md, step 0).
- **Every CI run:** `npm test` runs `test/coverage-protocol.test.mjs` on the committed snapshot. It fails on a gap, on
  a decline past its `reviewBy`, and on a snapshot older than 31 days, so a month without a refresh turns CI red on its
  own.
- **The window** is six months back from the refresh (`--months`, 1 to 36). An item that leaves the window leaves
  the check; its incident or decline stays as history. Two sources have a fixed start instead, because their incidents
  are rewritten from the snapshot: `osv-malicious` (`MALICIOUS_FLOOR`) and, since 24 Dec 2026, `osv-ghsa`
  (`GHSA_FLOOR`), both 1 January 2026. A malicious name or a critical advisory never leaves because time passed.
- **A public exploit for an Ubuntu kernel flaw** (a researcher's release, a news report of working code, or CISA's
  SSVC "Exploitation: poc" in cisagov/vulnrichment) puts it in scope whatever Ubuntu's priority: add it to
  `PUBLIC_EXPLOIT` in `scripts/coverage/ubuntu.mjs` with its reason and source the day it is seen, then refresh and
  regenerate `linux-kernel` (owner, 13 Dec 2026, after CVE-2026-143204 was rated medium and so left out).
- **Every two hours, in CI** (from 0.1.19 daily at 06:17 UTC; every two hours from 13 Dec 2026, the owner's roadmap
  step 1): `.github/workflows/coverage-sweep.yml` runs the refresh and the check at 17 past every even hour (UTC), one
  run at a time, and by hand (`workflow_dispatch`, with no inputs, so a manual run does what the schedule does). It
  renders every gap into one Markdown file, "Coverage gap" rows identity- and equivalence-class first
  (`scripts/coverage/gap-issues.mjs --out`), and publishes it as the run's job summary. It files **no** GitHub issues
  (it did until 22 Dec 2026; the growing list belonged in a tracked file, not the Issues tab). The run fails on
  an incomplete read, an expired or malformed decline, anything known to be exploited, and any gap from Apple, CERT/CC,
  Chrome or GitLab. New records in the three lists a script regenerates (malicious packages, critical npm and PyPI
  advisories, Ubuntu) are listed in the summary with a warning, and fail the run only once more than 500 wait
  (24 Dec 2026: OSV adds such records every hour, so the run was red every time and red said nothing). Its
  token has `contents: read` and nothing else — no issues, no contents write — and it never commits, pushes or opens a
  pull request: the day's snapshot and the rendered file stay in the runner. The tracked snapshot `COVERAGE-GAPS.md`
  moves only through a maintainer's refresh (`node scripts/coverage/gap-issues.mjs <check.json> --out COVERAGE-GAPS.md`).
  `test/coverage-sweep-0.1.19.test.mjs` holds the workflow to that, with a planted mutant of each rule. (The legacy
  `--repo owner/name` mode that opened one issue per gap is kept in the script, and tested, for callers that still want
  issues.)

## The metric: from "fix public" to "named"

The time from the day a fix is public (the incident's `fixPublished` date) to the day Wardlatch names it (the commit
that adds the incident, or the decline that answers it). Attackers can now turn a public fix into a working attack
within hours, so this is the number that measures whether Wardlatch keeps up.

- **Baseline: 91 days.** Apple's Audio fix CVE-2026-65339 shipped in macOS Tahoe 26.6.2 on 17 Aug 2026, and
  `apple-audio-2026-08` named it on 16 Nov 2026. The first coverage run found it as a gap; before the protocol nothing
  would have.
- **Target: under 24 hours.** The daily sweep files the issue within a day of the source publishing it. The rest is a
  human writing the incident or the decline.

Every EXPOSED line also says how long its own fix has been public ("fix public for N days (since YYYY-MM-DD)"), so a
reader sees the same clock.

## Proving the check can fail

The test replays the 16 Nov 2026 miss: with `apple-audio-2026-08` taken out, CVE-2026-65339 must come back as a GAP.
It also removes a decline (a gap), back-dates one (expired), takes a source away or shortens a read (INCOMPLETE), and
feeds the readers planted pages with a stray CVE number or a missing Impact line (each throws). Planted mutations of
the check's own code (the KEV count gate, the completeness term of `ok`, the privacy class, the expiry rule, the
notes reader's stray-CVE gate, entries without a CVE, the age gate, the release count gate, matching by CVE key)
were each caught by this test on 16 Nov 2026.

## Owner decisions open (16 Nov 2026)

- **D1.** Apple's 252 in-class fixes of the last six months that CISA does not list are declined until 30 Nov 2026 as
  "rolled up in `macos-2026-11`'s REVIEW, not named". Name them (each would make a Mac below its fix EXPOSED, which
  changes `macos-2026-11`'s decision that only KEV fixes are EXPOSED), name a chosen subset (privacy and sandbox, say),
  or keep them declined with that reason?
- **D2.** Self-hosted server products in CISA's catalog (Oracle, Atlassian, JFrog, Zimbra and the like) are declined
  as out of scope. Keep that scope?
- **D3.** 32 declines are marked `candidate`: the Linux kernel (7), WordPress core (4), Chrome V8 (3), GitLab (2),
  LiteLLM (2), and developer tools and packages (Nx Console, TanStack, Starlette, Langflow, MLflow, Ray, Strapi,
  Kestra, Gitea, TeamCity, Tomcat). Which become incidents?
- **D4.** The 31-day age gate and the `reviewBy` dates make CI fail on their own after a missed refresh or triage.
  Keep that, or move the gate to the release workflow only?
- **D5** (16 Nov 2026). Two Apple fixes are in scope only by the new `equivalence` class (CVE-2026-112511, Screen
  Sharing links; CVE-2026-84534, archive path handling). Declined until 30 Nov 2026 as D1 declines them. Same answer as
  D1, or name them?
- **D6** (16 Nov 2026). Six candidates from the `equivalence` class: libarchive CVE-2026-45110 (no fix released yet),
  yarn CVE-2026-11313 (no public record yet), node-tar CVE-2026-23950, app-builder CVE-2026-13723, pyca/cryptography
  CVE-2026-34073, GnuTLS CVE-2026-3833. Which become incidents, and when?
- **D7** (16 Nov 2026). `setuptools-2026-07` reads EXPOSED for the copies inside Apple's Command Line Tools and Xcode
  Pythons (setuptools 58.0.4 on the Mac this was written on), which a person cannot update in place. Keep EXPOSED, or
  make Apple's copies REVIEW, as `git-2026-11` does for Apple's git?
- **D8** (16 Nov 2026). `deno-2026-06` reads the official installer's `~/.deno/bin/deno` by a constant found in Deno's
  source (`Deno/<version>+<commit>`), not yet measured on a release build (that needs a download, which needs a yes). A
  build without it reads UNKNOWN, never SAFE. Measure it on a downloaded release before shipping?
  **Answered** (the owner, 16 Nov 2026: "yes"). Measured on Deno's official `deno-aarch64-apple-darwin.zip` for 2.7.13
  and 2.7.14, from Deno's GitHub releases, each verified against the SHA-256 published with it (2.7.13 `e2e63288…5378089`,
  2.7.14 `aeb5825f…bc9e4bb`); the programs were never run, only read. Each carries the constant once, as
  `Deno/2.7.13+eea9126` and `Deno/2.7.14+2d674b2`, the short commit run straight into the full one and TypeScript's
  `5.9.2`, next to a bare `Deno/<version>` (which the `+<commit>` anchor skips). The incident's pattern reads 2.7.13
  EXPOSED and 2.7.14 SAFE from them in a fixture tree (mise, asdf, `~/.deno/bin/deno` and Homebrew kegs). Homebrew's
  keg is now judged by the same bytes (the attacker's pass's A3t): a keg whose folder and program name different
  versions is UNKNOWN. The downloads were deleted afterwards; the tests copy only the bytes' shape.
