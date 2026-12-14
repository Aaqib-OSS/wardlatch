// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// A digest of everything a source's read fetched (roadmap step 3, owner 13 Dec 2026). The OSV archives already record a
// sha256 of their records; the five sources read as pages or feeds (apple-macos, cisa-kev, cert-vu, chrome-releases,
// gitlab-releases) recorded only counts, so "a complete read" rested on our word. Each now records `readSha256`: the
// sha256 of, in read order, every URL fetched and the sha256 of the body it answered, one line each. A changed byte in
// any body, a page left out, or a page read in another order gives another digest. Maintainer's tooling only.
import { createHash } from 'node:crypto';

export const DIGESTED = ['apple-macos', 'cisa-kev', 'cert-vu', 'chrome-releases', 'gitlab-releases'];

/** A running digest of one source's reads. add(url, body) in read order; done() → { bodies, readSha256 }. */
export function readDigest() {
  const all = createHash('sha256');
  let bodies = 0;
  return {
    add(url, body) {
      if (typeof url !== 'string' || typeof body !== 'string') throw new Error('readDigest.add(url, body): two strings');
      all.update(`${url}\t${createHash('sha256').update(body, 'utf8').digest('hex')}\n`);
      bodies++;
      return body;
    },
    done() { return { bodies, readSha256: all.digest('hex') }; },
  };
}

/** What a snapshot source must carry to count as digested; [] when it does. */
export function digestProblems(source) {
  const why = [];
  if (!(Number.isInteger(source?.bodies) && source.bodies > 0)) why.push(`${source?.id}: no count of the bodies read`);
  if (!/^[0-9a-f]{64}$/.test(String(source?.readSha256 ?? ''))) why.push(`${source?.id}: no sha256 of what was read`);
  return why;
}
