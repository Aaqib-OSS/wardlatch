# The notebook (`--notebook <file>`)

**Status: shipped since 0.1.19** (forward-ported 8 Dec 2026, the `--notebook` decisions merged 10 Dec 2026). Off unless you give the `--notebook` flag, and off as root.

## What it is for

You fixed `/etc/ssl/cert.pem`. Then macOS updated, and the fix was gone. Apple says it plainly: "A macOS software
update can replace /etc/ssl/cert.pem with Apple's version" ([support.apple.com/en-us/149555](https://support.apple.com/en-us/149555)).
Where an administrator runs Fleet's policy for this incident, it goes back to failing when an update restores the
file: [Fleet's guide](https://fleetdm.com/guides/find-and-fix-emudhra-intermediate-ca-exposure) says to keep it in place
for that, and Fleet's own configuration for its own Macs then runs the fix again
([github.com/fleetdm/fleet/pull/56810](https://github.com/fleetdm/fleet/pull/56810), merged 28 Oct 2026).
Wardlatch's own live check, though, says EXPOSED, exactly as it would on a Mac that was never fixed: its output can't
tell you that you *had* fixed it and something undid it.

With `--notebook`, Wardlatch writes down what it measured in the system CA bundle, and the next run compares:

    npx wardlatch@latest --notebook ~/.wardlatch-notebook.json

    REVIEW   /etc/ssl/cert.pem: the notebook recorded it fixed, and it is not now
             the notebook recorded that on 2026-10-29 (UTC) this file held 126 certificates and neither withdrawn
             root; this run measured 128, and both are back: AAA Certificate Services (Comodo, via the Sectigo
             cross-sign) and emSign ECC Root CA - G3. By that record, it was fixed then, and something has put
             them back since: apply the fix again. ...

The warning repeats at every run until the file is clean again, so a run nobody read (from `cron`, say) does not use
it up. The notebook does not remind you to run Wardlatch: it makes the run you do make say more.

## The rule

**The notebook can raise an alarm. It can never silence one.**

- Every verdict is the live measurement's. The notebook only adds `REVIEW` lines, and `REVIEW` never changes the exit
  code. It cannot remove, soften or produce a SAFE, EXPOSED or UNKNOWN line.
- A warning needs a withdrawn root to be in the bundle **now**, measured in this run. The notebook supplies only the
  "then". So a forged notebook can at worst fail to warn you — which is where you are without one — or call a root
  "back" that really is there now.
- A missing, corrupt, truncated, forged, newer-version, linked, unreadable or someone else's notebook is "no history":
  the same lines and exit code as no notebook, and a line saying why. So is one holding no reading at all, which no run
  of Wardlatch's writes: the run says it has no history rather than that it compared with what the file recorded.
- So is one holding a reading dated more than a day after the run: nothing is a record of a fix on a date that has not
  happened. That notebook is also left alone rather than written over, because its readings may be the genuine ones of
  a clock that was right, and a clock set back must not throw away the time before it. Set the clock right and every
  reading is used again.
- Nothing from the notebook is printed but numbers, a date and fingerprints it is checked to hold. Root names come
  from Wardlatch's incident file.

## What it measures

For each system CA bundle (`/etc/ssl/cert.pem`; on Linux, the distribution's bundle) it reads every certificate's own
bytes — never the name lines or the `SHA256 Fingerprint=` lines Apple prints above each one — and records the file's
SHA-256, its size, how many certificates it holds, and which of the incident's withdrawn roots are in it. A bundle with
any block it cannot decode is never recorded as clean, and neither is one with no certificate in it at all: a root
found is found, but "absent" needs a scan that read something and read all of it. So an empty or half-written
`/etc/ssl/cert.pem` — the state the file passes through during a macOS update — is not written down as a fix.
Each file is measured once, under the first of its names: where `/etc/ssl/cert.pem` is a link to the distribution's
bundle, one revert is one warning, not two.

## The file

- Yours: mode 0600, written only by the account that runs Wardlatch. Run as root (under `sudo`, say), Wardlatch
  neither reads nor writes it, and says so: as root it would be writing into a folder your account can change, where
  a program running as you could swap a folder on the path for a link between the check and the write. Run Wardlatch
  without `sudo` to keep a notebook. (This is the recommended answer to a question the owner has not decided yet.)
- Written atomically: a new file beside it (`.<name>.<pid>.<random>.tmp`, created with `O_EXCL | O_NOFOLLOW`), synced,
  then renamed over the old one. If the run is killed half-way, the old notebook is untouched; the new file's start may
  be left beside it, and is safe to delete.
- Never through a link, and only over a file that is already a notebook of this version and yours: a mistyped
  `--notebook ~/.zshrc` is refused and left alone.
- Small: per incident and file, the last reading and the last clean one. It keeps no history beyond that. Delete it
  to start again.
- Never sent anywhere. Nothing in `lib/notebook.mjs` opens a connection.

## Other tools that do this

Re-checking after each update is not a new idea, and tools for managed Macs already offer it where an administrator
sets them up: [Fleet's guide](https://fleetdm.com/guides/find-and-fix-emudhra-intermediate-ca-exposure) gives a policy
and says to keep it in place to see any Mac where an update restores the file, and in
[Fleet's own configuration](https://github.com/fleetdm/fleet/pull/56810) a failing policy runs the fix again;
[Zentral's post](https://www.zentral.com/resources/blog/20261023_emudhra_ca_compromise/) runs its check as a recurring
job, hourly during the incident rather than its default of once a day, and publishes an event each time the result
changes. General file-integrity monitors (osquery `file_events`, AIDE, Tripwire, Auditbeat) notice that the
file changed, without saying which roots. The notebook is for a machine with none of those: it remembers your own last
clean reading and says, in one line, what came back.
