// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
//
// Apple build parity (14 Dec 2026). Apple ships its own builds of open-source programs and backports fixes without
// changing the version they report, so the version number alone cannot tell a fixed Apple build from an unfixed one.
// This reads the program's own bytes for a string a specific upstream fix added, beside a string the same code carries
// in every build (the control): the fix string present means the fix is in; absent, with the control present, means it
// is not; the control absent means the code was not found, so nothing is claimed (never SAFE). Nothing is run.
//
// It is gated: the main scan does not include apple-parity incidents unless `--apple-parity` is passed (or the
// incident is named with `--incident`). The flaws it names are below the normal coverage bar on their own; the point
// is parity — that the version number understates what is open — not the severity of any single one.
//
// Apple's `/usr/bin/curl` links libcurl from macOS's shared library cache, so the strings live there, not in the small
// launcher binary. Each marker is counted across the program file and every cache file, read in pieces, never run.
import { listDir, scanBytes, pathState } from './files.mjs';
import { safe, saw } from './report.mjs';
import { platform } from 'node:os';
import { join } from 'node:path';

export const DYLD_DIRS = ['/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld', '/System/Library/dyld'];
const CACHE_FILE = /^dyld_shared_cache_[a-z0-9_]+(?:\.\d+)?$/;
const CACHE_MAX = 8 * 1024 * 1024 * 1024;   // one cache file; the whole set is a few GB, read once below

/** The files whose bytes hold the program's code: the program itself, and macOS's shared library cache (where a
 *  dynamically linked program's library code lives). → string[] of readable regular files. */
export function parityFiles(program, dirs = DYLD_DIRS, os = platform()) {
  const files = [];
  if (pathState(program) === 'file') files.push(program);
  if (os === 'darwin') for (const dir of dirs) {
    const names = (listDir(dir).entries ?? []).map((e) => e.name).filter((n) => CACHE_FILE.test(n)).sort();
    for (const n of names) files.push(join(dir, n));
  }
  return files;
}

/** Count every needle across the given files in one pass each (never run). → Map(needle → total count), or null if a
 *  file could not be read whole (then the answer is not trustworthy and the caller reports UNKNOWN). */
export function countAcross(files, needles) {
  const bufs = needles.map((s) => Buffer.from(s));
  const total = new Map(needles.map((s) => [s, 0]));
  for (const f of files) {
    const r = scanBytes(f, { count: bufs, maxBytes: CACHE_MAX });
    if (!r) return null;
    r.counts.forEach((c, i) => total.set(needles[i], total.get(needles[i]) + c));
  }
  return total;
}

/**
 * One row per marked flaw. `inc.program` is the Apple program; `inc.markers` is [{ cve, title, severity, control,
 * fix }]. Off a Mac, one row saying the build is not present. Each flaw:
 *   fix string found                       → SAFE (Apple carried the fix back)
 *   fix absent, control found              → EXPOSED (the fix is not in this build)
 *   control absent (or a file unreadable)  → UNKNOWN (the code was not read; never SAFE)
 */
export function checkAppleParity(inc, { dirs = DYLD_DIRS, os = platform() } = {}) {
  const label = inc.label ?? `Apple's ${inc.program}`;
  if (os !== 'darwin') return [{ what: inc.product, label, version: '', file: inc.program, status: 'UNKNOWN', reason: `this system is ${os}, not macOS: Apple's ${inc.program} is not here` }];
  const files = parityFiles(inc.program, dirs, os);
  if (!files.length) return [{ what: inc.product, label, version: '', file: inc.program, status: 'UNKNOWN', reason: `neither ${inc.program} nor macOS's shared library cache was found` }];
  const needles = [...new Set(inc.markers.flatMap((m) => [m.control, m.fix]))];
  const counts = countAcross(files, needles);
  const base = (m) => ({ what: inc.product, label: `${label} — ${m.cve}`, version: '', file: inc.program });
  if (!counts) return inc.markers.map((m) => ({ ...base(m), status: 'UNKNOWN', reason: `the bytes of ${inc.program} or macOS's shared library cache could not be read whole, so the fix for ${m.cve} could not be looked for` }));
  return inc.markers.map((m) => {
    const haveFix = counts.get(m.fix) > 0, haveControl = counts.get(m.control) > 0;
    if (haveFix) return safe([saw(inc.program), ...files.slice(1, 2).map((f) => saw(f))], { ...base(m), reason: `read from the program's own bytes: it carries the message the fix for ${m.cve} adds ("${m.fix}"), so Apple carried that fix back` });
    if (!haveControl) return { ...base(m), status: 'UNKNOWN', reason: `the message every build carries beside the ${m.cve} fix ("${m.control}") was not found, so its absence says nothing (the code was not read)` };
    return { ...base(m), status: 'EXPOSED', severity: m.severity, title: m.title, reason: `read from the program's own bytes, not its version: the fix for ${m.cve} (${m.title}) adds the message "${m.fix}", and this build does not carry it, while the message every build carries beside it ("${m.control}") is there, so the code was read. ${m.note ?? ''}`.trim() };
  });
}
