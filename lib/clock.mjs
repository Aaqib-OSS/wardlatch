// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// How old a list built into Wardlatch is, for a check whose SAFE means "at the newest release we know of". Such a SAFE
// is only as true as the list is current: when Apple ships macOS Tahoe 26.7.4, a Mac on 26.7.3 is behind, and a list
// that still ends at 26.7.3 would call it SAFE until Wardlatch is republished (the pattern review of 16 Nov 2026).
// So once the list is older than STALE_AFTER_DAYS, such a version is REVIEW, never SAFE, and the line says why.
//
// "Now" is the later of the system clock and the newest modification time of a few files the system itself rewrites
// when it is updated, so a clock set back does not make an old list look new. Nothing is run and nothing is sent:
// each file is stat()ed, never opened. A file that can't be read is left out; it can only make "now" later, never earlier.
//
// fix/clock-false-safe (14 Dec 2026): a file changed later than the clock proves the clock is behind, but not by how
// much. Taking that file's time as "today" made a clock set back turn a stale list fresh: on 14 Dec a list read on
// 13 Nov is 31 days old (REVIEW), but with the clock set back the newest system file (an update on, say, 20 Nov) became
// "today" and the list read 7 days old, SAFE (properties.test.mjs c1, NFS_SEED=1526595585). So a clock behind the
// system's own files is `clockBehind`, and a list judged against it is stale: today can't be placed.
import { mtimeMs } from './files.mjs';

/** Days a built-in "latest known" list stays trusted for a SAFE. One constant, for every such check (lib/macos.mjs). */
export const STALE_AFTER_DAYS = 30;   // owner, 16 Nov 2026: 30, not 21 (Apple often goes 2-6 weeks between updates)
const DAY_MS = 86400000;

/** Files whose modification time is a lower bound on today, by platform. Each is rewritten by the system's own updates. */
export const CLOCK_FILES = {
  darwin: [
    '/System/Library/CoreServices/SystemVersion.plist',                                      // every macOS update
    '/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist',         // XProtect's background updates
    '/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist',
    '/private/var/db/receipts',                                                               // a folder: every installed package
  ],
  linux: ['/etc/os-release', '/var/lib/dpkg/status', '/var/lib/rpm', '/var/lib/pacman/local', '/var/lib/apk/db/installed'],
};

/**
 * Today, as the later of the clock and the files' modification times. → { now, from, clock }: `from` names which one
 * won ("the system clock", or "the modification time of <file>"), so a line that rests on it can say so.
 */
export function effectiveNow({ clock = Date.now(), files = CLOCK_FILES[process.platform] ?? [], mtime = mtimeMs } = {}) {
  let best = { now: clock, from: 'the system clock' };
  for (const f of files) {
    const t = mtime(f);
    if (Number.isFinite(t) && t > best.now) best = { now: t, from: `the modification time of ${f}` };
  }
  return { ...best, clock, clockBehind: best.now > clock };
}

const isoDay = (ms) => (Number.isFinite(ms) ? new Date(ms).toISOString().slice(0, 10) : 'unknown');

/** Whole days from `listedOn` (YYYY-MM-DD, UTC) to `now` (ms); NaN when either can't be placed. */
export function listAgeDays(listedOn, now) {
  const at = /^\d{4}-\d{2}-\d{2}$/.test(String(listedOn ?? '')) ? Date.parse(`${listedOn}T00:00:00Z`) : NaN;
  return Number.isFinite(at) && Number.isFinite(now) ? Math.floor((now - at) / DAY_MS) : NaN;
}

/**
 * How long an incident's fix has been public (release/0.1.19-candidate, the machine-speed moves: attackers can turn a
 * public fix into an exploit in hours, so an EXPOSED line says how long the fix has been out). `fixPublished` is the
 * incident's own field: { date: 'YYYY-MM-DD', source } when the advisory's date is known, { date: null, why } when it
 * is not (a compromise, not a fixed release). `today`: { now } from effectiveNow, the same "today" as every other
 * date check. Never invents a date: a date that can't be placed, or one after today, is "fix date unknown".
 * → { days: number | null, since, text }
 */
export function fixAge(fixPublished, today = effectiveNow()) {
  const since = fixPublished?.date ?? null;
  const days = since ? listAgeDays(since, today?.now) : NaN;
  if (!Number.isFinite(days) || days < 0) return { days: null, since, text: `fix date unknown${since ? ` (the advisory's date, ${since}, is after today by this machine's clock)` : fixPublished?.why ? `: ${fixPublished.why}` : ''}` };
  return { days, since, text: `fix public for ${days} day${days === 1 ? '' : 's'} (since ${since})` };
}

/**
 * null when the list read on `listedOn` is at most `maxDays` old as of `today` ({ now, from } from effectiveNow); otherwise
 * { days, reason }. Fails closed: a list date that can't be placed, or a "today" before it (the clock is behind), is stale.
 * `what` names the list ("list of Apple releases"); `check` is the advice that ends the reason.
 */
export function staleList(listedOn, today, { what, check, maxDays = STALE_AFTER_DAYS }) {
  const days = listAgeDays(listedOn, today?.now);
  if (!Number.isFinite(days)) return { days: NaN, reason: `when Wardlatch's ${what} was read (${listedOn || 'not recorded'}) could not be placed against today, so it is not known to be current; ${check}` };
  if (days < 0) return { days, reason: `this machine's date (from ${today.from}) is before ${listedOn}, the day Wardlatch's ${what} was read, so how old that list is can't be known; ${check}` };
  if (days > maxDays) return { days, reason: `Wardlatch's ${what} is ${days} days old (read ${listedOn}; today's date from ${today.from}), and a newer release may have come out since; ${check}` };
  // the clock is behind a file the system rewrote, so it was set back by an unknown amount: today can't be placed, and a
  // list that only looks current by that file's date is not known to be current (fails closed, like a clock before it)
  if (today?.clockBehind) return { days, reason: `this machine's clock (${isoDay(today.clock)}) is behind ${today.from} (${isoDay(today.now)}), so it has been set back by an unknown amount and how old Wardlatch's ${what} (read ${listedOn}) is can't be known; ${check}` };
  return null;
}
