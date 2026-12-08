// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The notebook (--notebook <file>; OFF unless that flag is given): what the last run measured in the system CA bundle,
// kept in one file of the person's own, so a later run can say "on 29 Oct this file held 126 certificates and neither
// withdrawn root; now it holds 128, and both are back". Apple's own article says a macOS software update can replace
// /etc/ssl/cert.pem with Apple's version (support.apple.com/en-us/149555, 29 Oct 2026). Where an administrator runs
// Fleet's policy for this incident, it goes back to failing when an update restores the file: Fleet's guide says to keep
// it in place for that (fleetdm.com/guides/find-and-fix-emudhra-intermediate-ca-exposure), and Fleet's own
// configuration for its own Macs then runs the fix again (github.com/fleetdm/fleet/pull/56810, merged 28 Oct 2026).
// Wardlatch's own live check says EXPOSED on such a Mac, as it would on one never fixed; what the notebook adds is
// telling "fixed, and undone since" from "never fixed", on a machine of the person's own.
//
// THE RULE, which every function here is written to: the notebook can raise an alarm and can never silence one.
//   - The live measurement decides every verdict. Nothing here makes, changes or removes a result row; the caller adds
//     the one kind of row this file describes, REVIEW, which never changes the exit code.
//   - A warning needs the LIVE bundle to hold a withdrawn root now. The notebook supplies only the "then": a forged one
//     can at worst say "back" about a root that is really there now, or fail to warn — where a person with no notebook
//     already is. It can never make anyone less safe.
//   - Nothing from the notebook is printed as text: only numbers, a date and fingerprints it is checked to hold, and the
//     fingerprints are named from the incident file, never from the notebook.
//   - A missing, corrupt, forged, newer-version, future-dated, linked, unreadable or someone else's notebook is
//     "no history": never an error, a crash or a different verdict.
// Written atomically, 0600, in the notebook's own folder, never through a link, and only over a file that is already a
// notebook of this version and the person's own. It is never sent anywhere: nothing here opens a connection.
// Every read and the one write go through lib/files.mjs, the only file that touches node:fs; the write is its
// replaceAtomically(), which only this file may import (test/conventions.test.mjs).
import { createHash } from 'node:crypto';
import { isAbsolute } from 'node:path';
import { readCapped, pathState, fileId, readNoFollow, replaceAtomically } from './files.mjs';

export const FORMAT = 'wardlatch-notebook';
export const VERSION = 1;
const ABOUT = 'Wardlatch\'s notebook: what earlier runs measured in the system CA bundle, kept on this computer so a later run can say what changed. Wardlatch never sends it anywhere. Delete it to start again.';
// how every notebook this version writes begins: a file that does not is never replaced (a mistyped --notebook ~/.zshrc)
const MAGIC = `{\n "format": "${FORMAT}",\n "version": `;
const MAX_NOTEBOOK = 256 * 1024;      // 64 entries of about 600 bytes, with room to spare
const MAX_BUNDLE = 8 * 1024 * 1024;   // Apple's is 333,483 bytes; a Linux bundle about 220 KB
const MAX_ENTRIES = 64;

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
// the form lib/incidents/*.json and `openssl x509 -fingerprint -sha256` write: upper case, colon-separated
const fingerprint = (der) => sha256(der).toUpperCase().match(/../g).join(':');

/** Whether `d` is exactly one DER SEQUENCE: the tag, a definite length, and that many bytes, nothing more or less. */
function wholeDer(d) {
  if (d.length < 2 || d[0] !== 0x30) return false;
  let len = d[1], hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || d.length < 2 + n) return false;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + d[2 + i];
    hdr = 2 + n;
  }
  return hdr + len === d.length;
}

/**
 * The bundles to measure, from `paths` (lib/discover.mjs SYSTEM_BUNDLES): each regular file there, in the order given,
 * and each FILE once. A name that is a link to a file named before it, or another hard link to it, is left out, so one
 * file is one reading and one warning: a Linux system can make /etc/ssl/cert.pem a link to its own bundle, and one
 * revert then gave two REVIEW rows. Files are told apart by device and inode (lib/files.mjs fileId), never by content:
 * two copies are two files, and each is measured.
 */
export function bundlesToMeasure(paths) {
  const seen = new Set();
  return paths.filter((p) => {
    if (pathState(p) !== 'file') return false;
    // (a file that can't be identified now, gone since, is kept under its name; measureBundle() then finds nothing)
    const id = fileId(p) ?? p;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

/**
 * The CA bundle at `path`, measured by each certificate's own bytes: never by the "=== " name lines or the
 * "SHA256 Fingerprint=" lines Apple prints above each block, which a copy can keep after its certificate is gone.
 * → { path, measured: true, sha256, size, certificates, complete, checked, present } or { path, measured: false, reason }.
 * `certificates` counts every BEGIN line of a certificate kind; `complete` is true only when there was at least one of
 * them and every one was decoded to a whole DER certificate and fingerprinted. A root in `present` was found; one not
 * in it is ABSENT only when `complete` is true. (A scan once decoded 1 of 128 certificates and its positive control
 * still passed, because the one it decoded was the one it looked for: found is valid from a partial scan, absent is
 * not. For the same reason a bundle with NO certificate in it is not complete: `decoded === certificates` is true at
 * 0 === 0, and a scan that decoded nothing establishes nothing as absent. An empty or half-written /etc/ssl/cert.pem
 * was recorded as a clean reading of "0 certificates and neither withdrawn root", and the next run over a normal
 * bundle then warned that something had put them back.)
 */
export function measureBundle(path, roots) {
  const st = pathState(path);
  if (st !== 'file') return { path, measured: false, reason: st === 'gone' ? 'not there' : st === 'denied' ? 'could not be opened' : 'not a regular file' };
  const buf = readCapped(path, MAX_BUNDLE);
  if (!buf) return { path, measured: false, reason: `could not be read, or is larger than ${MAX_BUNDLE / 1024 / 1024} MB` };
  const text = buf.toString('latin1');
  // CERTIFICATE, TRUSTED CERTIFICATE, X509 CERTIFICATE: every kind is counted, only the plain one is decoded, so a
  // bundle holding another kind is never complete
  const certificates = (text.match(/-----BEGIN [A-Z0-9 ]*CERTIFICATE-----/g) ?? []).length;
  const seen = new Set();
  let decoded = 0;
  for (const m of text.matchAll(/-----BEGIN CERTIFICATE-----[ \t]*\r?\n([A-Za-z0-9+/=\s]*?)-----END CERTIFICATE-----/g)) {
    const b64 = m[1].replace(/\s/g, '');
    if (!b64 || b64.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) continue;
    const der = Buffer.from(b64, 'base64');
    if (!wholeDer(der)) continue;
    decoded++;
    seen.add(fingerprint(der));
  }
  const checked = roots.map((r) => r.sha256);
  return { path, measured: true, sha256: sha256(buf), size: buf.length, certificates, complete: certificates > 0 && decoded === certificates, checked, present: checked.filter((f) => seen.has(f)) };
}

// ---------------------------------------------------------------------------------------------------------------------
// reading: anything but a notebook of this version, the person's own, is "no history"

const FP = /^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/;
const HEX = /^[0-9a-f]{64}$/;
const AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const isObject = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);
const exactly = (o, keys) => isObject(o) && Object.keys(o).sort().join('\n') === [...keys].sort().join('\n');
const count = (x) => Number.isSafeInteger(x) && x >= 0;
const fps = (a, max) => Array.isArray(a) && a.length <= max && a.every((x) => typeof x === 'string' && FP.test(x)) && new Set(a).size === a.length;

// How far after the run a reading's date may be and still be read as a record of the past. A clock can be hours out
// without anything being wrong (an unsynchronised one, a machine back from sleep); a day is past that. Nothing is a
// record of a fix on a date that has not happened: such a notebook is not USED (the alarm would state the future date
// as the day the file was fixed) and is not REPLACED either, because the readings in it may be the genuine ones of a
// clock that was right, and a clock set back must not throw away the year before it.
const FUTURE_SLACK = 24 * 60 * 60 * 1000;

/** What is wrong with one reading, or null. A clean reading lists no root present. `now` is this run's clock. */
function badReading(r, clean, now) {
  if (!exactly(r, ['at', 'sha256', 'size', 'certificates', 'checked', 'present'])) return 'a reading has missing or unknown fields';
  if (typeof r.at !== 'string' || !AT.test(r.at) || !Number.isFinite(Date.parse(r.at))) return 'a reading has no valid date';
  if (Date.parse(r.at) > now.getTime() + FUTURE_SLACK) return { why: 'a reading is dated after this run, so it is no record of the past (a clock set back, or a forged notebook)', keep: true };
  if (typeof r.sha256 !== 'string' || !HEX.test(r.sha256)) return 'a reading has no valid digest';
  if (!count(r.size) || !count(r.certificates)) return 'a reading has a count that is not a whole number';
  if (!fps(r.checked, 16) || !r.checked.length) return 'a reading has no valid list of the roots it looked for';
  if (!fps(r.present, 16) || !r.present.every((f) => r.checked.includes(f))) return 'a reading lists a root it did not look for';
  if (clean && r.present.length) return 'a clean reading lists a root as present';
  return null;
}

/** What is wrong with a parsed notebook, or null. `newer` when a later Wardlatch wrote it; `keep` when what is there
 *  must not be replaced either. `now` is this run's clock. */
function badNotebook(j, now) {
  if (!isObject(j) || j.format !== FORMAT) return { why: 'it is not a Wardlatch notebook' };
  if (Number.isSafeInteger(j.version) && j.version > VERSION) return { why: `it was written by a newer Wardlatch (notebook version ${j.version})`, newer: true };
  if (j.version !== VERSION) return { why: 'its version is not one this Wardlatch writes' };
  if (!exactly(j, ['format', 'version', 'about', 'entries'])) return { why: 'it has missing or unknown fields' };
  if (typeof j.about !== 'string' || j.about.length > 1000) return { why: 'it has missing or unknown fields' };
  if (!Array.isArray(j.entries) || j.entries.length > MAX_ENTRIES) return { why: 'its list of entries is not valid' };
  // no reading is no history: an empty list parsed clean and became an empty history, which is truthy, so the run said
  // it had "compared with what it recorded" -- a comparison against nothing, said as if it had happened. No run of ours
  // writes one (nothing is written unless something was measured completely), so it arrives forged or hand-edited; it
  // is still a notebook of ours, so the next run may put a real one there.
  if (!j.entries.length) return { why: 'it holds no reading of any file yet' };
  const keys = new Set();
  for (const e of j.entries) {
    if (!exactly(e, ['incident', 'path', 'last', 'clean'])) return { why: 'an entry has missing or unknown fields' };
    if (typeof e.incident !== 'string' || !ID.test(e.incident)) return { why: 'an entry names no valid incident' };
    if (typeof e.path !== 'string' || e.path.length > 4096 || !isAbsolute(e.path) || CONTROL.test(e.path)) return { why: 'an entry names no valid file' };
    const k = `${e.incident}\n${e.path}`;
    if (keys.has(k)) return { why: 'a file is entered twice' };
    keys.add(k);
    const bad = badReading(e.last, false, now) ?? (e.clean === null ? null : badReading(e.clean, true, now));
    if (bad) return typeof bad === 'string' ? { why: bad } : bad;
  }
  return null;
}

/**
 * The notebook at `path` → { history: entries | null, reason, replaceable }. `history` null is "no history", with
 * `reason` saying why. `replaceable`: whether writeNotebook() may put a new notebook there — only when nothing is there,
 * or the file there is the person's own, readable, and begins as a notebook this version writes (a truncated one
 * included), and was neither written by a newer Wardlatch nor dated after `now` (this run's clock, the caller's for a
 * test). Never throws.
 */
export function readNotebook(path, now = new Date()) {
  const none = (reason, replaceable = false) => ({ history: null, reason, replaceable });
  // never through a link at its name, and checked and read on one descriptor (lib/files.mjs readNoFollow)
  const r = readNoFollow(path, MAX_NOTEBOOK);
  if (r.state === 'gone') return none('there was no notebook there yet', true);
  if (r.state === 'link') return none('it is a link, which Wardlatch does not follow: give --notebook the file it points to');
  if (r.state === 'other') return none('it is not a regular file');
  if (r.state === 'large') return none(`it is larger than ${MAX_NOTEBOOK / 1024} KB, so it is not a notebook Wardlatch wrote`);
  if (r.state !== 'file') return none(`it could not be read (${r.code ?? 'error'})`);
  const uid = process.geteuid?.();
  if (uid !== undefined && r.uid !== uid) return none('it belongs to another user');
  const text = r.buf.toString('utf8');
  const ours = text.startsWith(MAGIC);
  // others could have written what it says: not read, but replaced by one only this user can write
  if (r.mode & 0o022) return none('other users can write to it', ours);
  let j;
  try { j = JSON.parse(text); } catch { return none('it is not complete JSON', ours); }
  const bad = badNotebook(j, now);
  if (bad) return none(bad.why, ours && !bad.newer && !bad.keep);
  return { history: j.entries.map((e) => ({ incident: e.incident, path: e.path, last: e.last, clean: e.clean })), reason: null, replaceable: true };
}

// ---------------------------------------------------------------------------------------------------------------------
// comparing: a warning needs a root present NOW, and a complete clean reading from before in which it was absent

/**
 * `live`: [{ incident, roots, m }] with m from measureBundle(). → one warning per bundle whose clean reading (complete,
 * no withdrawn root) the notebook holds, that has a root it looked for then present now:
 * [{ incident, path, then, now, back }], `back` the fingerprints. A root that was not looked for then (an incident
 * that gained a root since) is never called "back". Nothing else is ever returned: no "fixed", no "unchanged".
 */
export function compareWithNotebook(history, live) {
  const out = [];
  for (const { incident, m } of live ?? []) {
    if (!m?.measured) continue;
    const e = (history ?? []).find((x) => x.incident === incident && x.path === m.path);
    if (!e?.clean) continue;
    const back = m.present.filter((f) => e.clean.checked.includes(f));
    if (back.length) out.push({ incident, path: m.path, then: e.clean, now: m, back });
  }
  return out;
}

/**
 * The entries to write: each complete live reading becomes the bundle's `last`, and its `clean` too when no withdrawn
 * root is present. While a root is present the old clean reading is KEPT, so the warning repeats at every run until
 * the file is clean again: a warning nobody read (a run from cron) must not be used up. An incomplete reading changes
 * nothing. Entries for other bundles and incidents are carried over as they were.
 */
export function nextEntries(history, live, now) {
  const map = new Map((history ?? []).map((e) => [`${e.incident}\n${e.path}`, e]));
  for (const { incident, m } of live ?? []) {
    if (!m?.measured || !m.complete) continue;
    const k = `${incident}\n${m.path}`;
    const reading = { at: now.toISOString(), sha256: m.sha256, size: m.size, certificates: m.certificates, checked: m.checked, present: m.present };
    const old = map.get(k);
    map.delete(k);   // re-entered last, so the newest are kept when the list is full
    map.set(k, { incident, path: m.path, last: reading, clean: m.present.length ? old?.clean ?? null : reading });
  }
  return [...map.values()].slice(-MAX_ENTRIES);
}

/** The notebook's text. It always begins with MAGIC. */
export const serialize = (entries) => `${JSON.stringify({ format: FORMAT, version: VERSION, about: ABOUT, entries }, null, 1)}\n`;

// ---------------------------------------------------------------------------------------------------------------------
// writing: a new file beside it, then one rename

/**
 * Puts the notebook's `text` at `path` through lib/files.mjs replaceAtomically(): a new 0600 file in the same folder
 * (O_EXCL | O_NOFOLLOW), written and synced, renamed over `path`; only nothing, or a regular file of this user's, is
 * replaced, and an interruption leaves the old notebook as it was. readNotebook()'s `replaceable` is checked by the
 * caller first. → { written, reason? }. Never throws.
 */
export const writeNotebook = (path, text) => replaceAtomically(path, text);
