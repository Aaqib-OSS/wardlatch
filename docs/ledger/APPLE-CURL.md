# Apple build ledger: curl (14 Dec 2026)

Apple ships its own builds of open-source programs and backports fixes without changing the version they report. This
ledger asks, for each one: which upstream flaws apply to Apple's build, which ones Apple says it fixed, and, for the
rest, whether the program's own bytes carry the fix. It is research, not a Wardlatch check: nothing here changes what
`npx wardlatch` reports.

## The build read

macOS 27.2.1 (26B131), Apple silicon. `/usr/bin/curl -V`: curl 8.7.1 (released 27 Mar 2024), libcurl 8.7.1,
SecureTransport and LibreSSL 3.3.6 (MultiSSL), zlib 1.2.12. Protocols: dict file ftp ftps gopher gophers http https
imap imaps ipfs ipns ldap ldaps mqtt pop3 pop3s rtsp smb smbs smtp smtps telnet tftp; features include GSS-API,
Kerberos, SPNEGO, NTLM, HTTP2, HSTS, HTTPS-proxy. No SSH (scp, sftp), wolfSSL, GnuTLS, Schannel or libssh. libcurl is
in macOS's shared library cache (`/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld`), not a file of its own.

## Method

1. **Applies:** curl's own list (`https://curl.se/docs/vuln.json`, read 14 Dec 2026) names 8.7.1 among the affected
   versions of 62 flaws. 14 are in code Apple's build does not have (wolfSSL, wolfSSH, GnuTLS, libssh, libssh2,
   Schannel, SSH, SCP, SFTP), leaving 48.
2. **Apple says:** every macOS security note since 1 Mar 2024 (90 releases in Apple's index; 79 pages read with
   Wardlatch's parser, the two its completeness gate refused checked by hand, the rest have no page) for an entry named
   curl. Apple names 7 of the 48 as fixed (below).
3. **The bytes say:** for each of the 48, curl's own record names the fix commit. A string the commit added to `lib/`
   or `src/`, not in curl 8.7.1's source, is a marker; a string from the same source file that every build has is its
   control. Apple's `/usr/bin/curl` and every file of the shared cache are read for both (read, never run). A marker
   is evidence only where it is part of the fix itself: in a large rewrite, Apple's backport may not carry it.

**The method was checked against Apple's own word first:** CVE-2025-14017, which Apple's notes say is fixed (macOS
26.5, Sequoia 15.7.8, Sonoma 14.8.8), carries its marker (`LDAP: cannot setup connect to %s:%u`) in Apple's libcurl,
beside its control. Apple backports upstream's patch, text included.

## Results

| Flaw | curl's rating | Apple's notes | Bytes | Reading |
|---|---|---|---|---|
| CVE-2024-7264 ASN.1 date parser overread | Low | fixed: macOS 26.2, 15.7.3, 14.8.3 | no marker | Apple says fixed |
| CVE-2024-9681 HSTS subdomain overwrite | Low | fixed: macOS 15.4, 14.7.5, 13.7.5 | no marker | Apple says fixed |
| CVE-2025-14017 threaded LDAPS TLS options | Medium | fixed: macOS 26.5, 15.7.8, 14.8.8 | **marker present** | fixed, and the bytes agree |
| CVE-2025-14524 bearer token on cross-protocol redirect | Low | fixed: macOS 26.4, 15.7.5, 14.8.5 | no marker | Apple says fixed |
| CVE-2025-14819 OpenSSL partial chain policy | Low | fixed: macOS 26.5, 15.7.8, 14.8.8 | no marker | Apple says fixed |
| CVE-2026-3783 token leak, redirect and netrc | Medium | fixed: macOS 26.6, 15.7.8, 14.8.8 | no marker | Apple says fixed |
| CVE-2026-3784 proxy connection reuse | Low | fixed: macOS 26.6, 15.7.8, 14.8.8 | no marker | Apple says fixed |
| **CVE-2026-87864** IMAP APPEND with CRLF conversion | Low | not named | marker absent, control present | **NOT FIXED** — confirmed two ways: the byte marker, and a behavioral test (below) |
| CVE-2025-0725 gzip integer overflow | Low | not named | marker absent | **does not apply** — confirmed: Apple's curl links `libz.1.2.12.dylib`; the flaw needs zlib 1.2.0.3 or older |
| **CVE-2024-11053** netrc + redirect credential leak | Low | not named | marker absent, control present | **NOT FIXED** — was "unknown" by marker; a behavioral test (below) resolved it |
| CVE-2026-111480 pause use-after-free from a callback | Low | not named | marker absent | **unknown, by choice** — a safe test would mean triggering memory corruption on this machine; we do not |
| the other 37 | 27 Low, 10 Medium | not named | the fix adds no text | unknown |

## What it says

- Apple's curl reports 8.7.1, a version from March 2024, and is not 8.7.1: Apple's notes name seven later fixes in it,
  and the bytes confirm one. The version number alone overstates what is open.
- 39 applicable flaws are neither named by Apple nor readable in the bytes.
  "Unknown" is the honest reading, not "exposed".
- One is shown open: CVE-2026-87864 (published by curl 14 Oct 2026; not in macOS 27.2.1 of 9 Nov). Rated Low; it needs
  curl to upload over IMAP with CRLF conversion (`--crlf`) to a mailbox name an attacker controls.
- None of the 48 is rated High or Critical by curl, and none is in CISA's catalog, so none meets Wardlatch's bar for a
  check (docs/COVERAGE-PROTOCOL.md). The ledger stays research until one does.

## Behavioral tests (14 Dec 2026): breaking the marker theory

The marker read is cheap but circumstantial. For three of the four open questions we ran the program and watched
what it does, each against two controls built from curl's own signed source (GPG "Good signature, Daniel Stenberg"):
**8.7.1** (the version Apple reports, known unfixed) and **8.24.0** (current, known fixed). A test is trusted only
once the unfixed control reproduces the flaw and the fixed control does not. All tests are local to `127.0.0.1`, use
synthetic credentials, and carry no attack payload; they measure curl's own accounting, not a target.

### CVE-2026-87864 — the IMAP size guard (`scripts/ledger/imap_probe.py`)
The fix makes curl **refuse** an APPEND upload when CRLF conversion makes the size unknown. A local IMAP stub logs
what curl sends:

| build | behavior |
|---|---|
| 8.7.1 (unfixed control) | sends `APPEND … {29}` then 32 converted bytes — the literal understates the data |
| 8.24.0 (fixed control) | refuses: logs in, logs straight out, never sends APPEND |
| **Apple `/usr/bin/curl`** | **sends `{29}` for 32 bytes — like the unfixed control** |

Both controls behaved as expected, so the test is sound. Apple's curl lacks the guard. The byte marker agrees.

### CVE-2024-11053 — netrc password across a redirect (`scripts/ledger/netrc_probe.py`)
The leak only arises with `--location-trusted` (the user has already told curl to carry credentials across hosts).
Our first run used plain `--location`; the unfixed control did **not** leak, so that run was discarded as
inconclusive — the control has to fire first. With `--location-trusted`, a `.netrc` whose entry for the redirect
target omits the password:

| build | password sent to the second host |
|---|---|
| 8.7.1 (unfixed control) | **leaks** the first host's password |
| 8.24.0 (fixed control) | sends an empty password — no leak |
| **Apple `/usr/bin/curl`** | **leaks the first host's password — like the unfixed control** |

Apple's curl lacks this fix too. This upgrades the row from "unknown" to NOT FIXED. The marker string the fix adds
(`control code detected in .netrc credentials`) is absent from Apple's libcurl and present in 8.24.0 — consistent.

### CVE-2025-0725 — the zlib gate
Not a behavioral test but a fact: `otool -L /usr/bin/curl` links `/usr/lib/libz.1.dylib`, whose on-disk name is
`libz.1.2.12.dylib`. The flaw needs zlib 1.2.0.3 or older. It does not apply.

### CVE-2026-111480 — the one we will not test
The fix is for a use-after-free. A behavioral test means trying to corrupt curl's heap, on the primary machine. We
do not do that (WL-RD-001 §2: never weaken native protection to simplify testing). It stays unknown.

## What cannot be patched, and what can
Apple's `/usr/bin/curl` and its libcurl are on the sealed system volume, SIP-protected and Apple-signed. They cannot
be changed without disabling protections we will not disable. So the "patch" is not to the binary:
- **Detection:** the byte markers here are enough for Wardlatch to read Apple's libcurl and report these two as not
  fixed, with controls — the same method already shipped for git and Brotli.
- **Mitigation for a person:** for the IMAP case, do not use `/usr/bin/curl --crlf` to upload to IMAP. For the netrc
  case, do not pair `--netrc` with `--location-trusted`. Either way, Homebrew's curl (8.24.0, confirmed fixed here)
  carries both fixes.
- **Note on severity:** curl rates both Low, and neither is in CISA's catalog, so both sit below Wardlatch's normal
  coverage bar. The value here is "the version number understates what is open," not the severity of any one flaw, so
  the check ships **gated**: the incident `apple-curl-2026-12` (type `apple-parity`, read by `lib/appleparity.mjs`) is
  skipped by the ordinary scan and runs only with `npx wardlatch --apple-parity` (or `--incident apple-curl-2026-12`).
  The main scan stays as it was. On this Mac that gated run reads both CVEs **EXPOSED**, from the bytes, not the version.

## To reproduce

curl's list: `https://curl.se/docs/vuln.json`; each flaw's fix commit is its `affected[0].ranges` GIT `fixed` event;
the commit diff from `https://github.com/curl/curl/commit/<sha>.diff`; curl 8.7.1's source from
`https://curl.se/download/curl-8.7.1.tar.gz`. Apple's notes: `https://support.apple.com/en-us/100100` and each
release's page, read with `scripts/coverage/apple-notes.mjs`. The bytes: `lib/files.mjs` `scanBytes` over
`/usr/bin/curl` and every `dyld_shared_cache_*` file (not `.map` or `.atlas`).

Next in the ledger: LibreSSL 3.3.6, OpenSSH 10.5p1, libarchive 3.7.4, libxml2 2.9.13, zlib 1.2.12, sudo 1.9.17p2,
Python 3.9.6, bash 3.2.57, screen 4.00.03, Ruby 2.6.10, Tcl 8.5.9.
