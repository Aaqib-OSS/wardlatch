# `wardlatch snapshot` and `wardlatch diff` — differential verification

A version number cannot tell a fixed build from an unfixed one. Vendors — Apple most of all — backport security fixes
without changing the version their programs report, and ship new bytes under the same version. Wardlatch's scan already
answers this for a single moment by reading the program's own bytes. **Differential verification reads them at two
moments and says what changed.** For Apple's curl, the one tracked program with a byte-marker check, it also says
whether the fix looked for has arrived. For git it shows the hash and version; the scan's `git-2026-11` check gives git's
verdict.

## Use

```
# before an OS update
npx wardlatch@latest snapshot > before.json

# install the update, reboot, then:
npx wardlatch@latest snapshot > after.json
npx wardlatch@latest diff before.json after.json
```

`snapshot` **prints** a JSON fingerprint of the tracked system programs **now** to stdout — each program's SHA-256, the
version it reports, and, for the programs Wardlatch checks by byte markers, the marker verdict (SAFE / EXPOSED /
UNKNOWN). It **writes nothing itself**: you redirect it to a file, the same way the scan never changes anything. (A
one-line summary goes to stderr, so it doesn't land in the file.)

`diff` compares two snapshots and, per component, names what changed and whether it matches a claimed fix.

## What `diff` concludes

| Before → After | Verdict |
| --- | --- |
| EXPOSED → SAFE (byte marker) | **FIX LANDED** — the fix is now in the bytes |
| SAFE → EXPOSED | **REGRESSION** — the fix is gone |
| bytes changed, version **same**, no marker left exposed | **SILENT REBUILD** — new build, same version; verify it |
| bytes changed, version **same**, a marker still EXPOSED | **INCOMPLETE PATCH** — the rebuild did not close it |
| EXPOSED before and after | **STILL EXPOSED** — the update did not bring the fix |
| version changed, this file's bytes the same | **VERSION CHANGED, SAME BYTES** — the change is in a library it loads |
| the file could not be read, before or after | **COULD NOT BE COMPARED** — never called unchanged |
| bytes changed **and** version changed | an ordinary **update** — check the new verdict |
| nothing changed | **unchanged** |

`UNKNOWN` (the program's bytes could not be read in full) is never reported as SAFE or as a fix; a change in
readability is called out, not guessed.

## Posture

Read-only and local, the same as the scan. `snapshot` runs no incident's test host, opens no network connection of its
own, and **writes nothing** — it prints to stdout and you redirect it, so the "changes nothing" guarantee holds. `diff`
reads two local JSON files. A snapshot contains only program paths, hashes, versions,
the OS build, and verdicts — nothing about the contents of any file, and no personal data; it is safe to attach to a
disclosure.

## Machine-readable

`wardlatch diff before.json after.json --json` prints `{ "findings": [...] }` — one entry per verdict, for a CI gate or
a report. The snapshot file is itself JSON (`wardlatch_snapshot: 1`).
