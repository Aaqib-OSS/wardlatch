# Governance

Who decides, and what happens if they stop. Everything here is true as of 21 October 2026, evening, except "Review",
which was measured again on 31 October 2026, and "Continuity", updated on 10 December 2026; where something is only planned, it says so.

## Model

Wardlatch is a single-maintainer project published by Deimos AI LLC. The maintainer makes the final decision on
every change, release and incident, after discussion in the open: issues and pull requests on GitHub, with the reason
for a decision written in the commit message, the pull request or the changelog. Anyone may propose anything through
an issue or a pull request ([CONTRIBUTING.md](CONTRIBUTING.md)). A disagreement is settled by the maintainer, who says
why on the thread.

## Roles

| Role | Holder | Responsibilities |
|---|---|---|
| **Maintainer** | [@thearchitect0x-glitch](https://github.com/thearchitect0x-glitch) | Reviews and merges changes; keeps the incident data current as advisories change; answers issues; triages security reports within the times in [SECURITY.md](SECURITY.md); cuts and publishes releases ([docs/RELEASING.md](docs/RELEASING.md)); keeps CI green; keeps `fix/fix-macos.sh` and the copy served on www.deimoscore.com identical; owns the roadmap and these documents. Admin of this repository and an owner of the `wardlatch` package on npm, as is the successor. |
| **Successor** | [@mlimano5](https://github.com/mlimano5) | Named on 21 October 2026. Would take on every maintainer duty if the maintainer cannot continue. **Admin of this repository** since 21 October 2026: he can merge changes, manage issues and settings, and push release tags. **An owner of the `wardlatch` package on npm** since 21 October 2026. See "Continuity" below. |
| **Security contact** | The maintainer, through [SECURITY.md](SECURITY.md) | Receives private vulnerability reports, acknowledges them within 72 hours, and runs the response process. |
| **Contributors** | Anyone | Propose changes under the DCO and the testing policy in [CONTRIBUTING.md](CONTRIBUTING.md). |

## Review

Since 24 October 2026 (19:00 US Pacific; 25 October, 02:00 UTC) a repository ruleset, "main: changes come through
pull requests that pass CI", has covered `main`, with nobody allowed to bypass it, the admins included. A change
reaches `main` only through a pull request, and only after 13 checks pass: the tests on Node 18, 20 and 22 on Linux
and macOS (six), the Mac fix job on macOS and on Linux (its checksum; on macOS its harness on copies of a vendored
macOS `cert.pem` and the one-root shapes, on Linux that it refuses to run), coverage, ShellCheck, REUSE licence and
DCO sign-off checks, and CodeQL's analysis. `main` can't be deleted or force-pushed. Since 16 November 2026 the ruleset also requires
one approving review: a pull request reaches `main` only after someone other than its author approves it, under the
checklist in [CONTRIBUTING.md](CONTRIBUTING.md#review-standards). A second ruleset lets only
admins create, move or delete release tags (`v*`). OpenSSF Scorecard runs on pushes to `main` and weekly, and is not
a required check. Nobody, the admins included, can bypass either rule.

## Continuity

**Status: rehearsed.** Since 21 October 2026 a second person holds admin access to this repository and owns the
npm package with the maintainer, so either of them can merge changes, manage issues and settings, and publish a
release without the other. On 10 December 2026 the successor completed the rehearsal below, so this is now an access
list known to work, not only in place.

What the project needs to continue without the maintainer is small. There is no service, no database and no secret:
the source in this repository is the whole product, there is no build, and a release is a signed `v*` tag pushed by an
admin, after which [the release workflow](.github/workflows/release.yml) packs, attests and publishes it to npm once an
owner approves each job ([docs/RELEASING.md](docs/RELEASING.md)). So continuity comes down to two accesses held by a second person:

| Step | Status |
|---|---|
| A named successor with a published role | **Done**, 21 October 2026: @mlimano5, listed above |
| Admin access to this repository for the successor | **Done**, 21 October 2026. The repository moved from the maintainer's personal account to the Deimos AI organization, [deimos-hq](https://github.com/deimos-hq), the same day, so that a second person could hold admin rather than write access. Old links redirect |
| Owner of the `wardlatch` npm package for the successor | **Done**, 21 October 2026: `npm owner ls wardlatch` lists `architect.0x` and `mlimano` |
| A rehearsal: the successor merges a change and publishes a release without the maintainer | **Done**, 10 December 2026: @mlimano5 approved and merged [#100](https://github.com/deimos-hq/wardlatch/pull/100), pushed the release tag `v1.0.0` signed with his own key, approved the release workflow's `release` and `npm` jobs, and connected the npm package to that workflow as its trusted publisher. `wardlatch` 1.0.0 is on npm with provenance tying it to that tag and workflow run |

The release tag he pushed for 1.0.0 is signed with his own key, so [docs/RELEASING.md](docs/RELEASING.md)'s
verification step now lists his signing key next to the maintainer's.

The rehearsal in the last row is what turned the access list into something known to work; it is written up here
rather than assumed.

Outside this repository: the Mac fix download and the page at www.deimoscore.com/wardlatch/ are served from Deimos AI
LLC's website, which has its own access and is not covered here. If the site were unavailable, `fix/fix-macos.sh` in
this repository is the source, and its SHA-256 is fixed in CI.

## Changing this file

By a commit or pull request from the maintainer or the successor, reviewed by the other.
