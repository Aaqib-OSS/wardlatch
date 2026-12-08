// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// Preloaded (node --require) by test/never-false-safe/hostile.test.mjs into the command it runs: the clock reads
// WL_NFS_NOW (milliseconds since 1970) for every Date.now() and new Date(), and SystemVersion.plist is read from
// WL_NFS_PLIST (a file the test wrote, with the modification time the test gave it), for stat() and open() alike.
// Nothing else changes. Only a test loads it.
'use strict';
const fs = require('node:fs');
const NOW = process.env.WL_NFS_NOW ? Number(process.env.WL_NFS_NOW) : null;
if (NOW !== null) {
  const Real = Date;
  class Fixed extends Real { constructor(...a) { if (a.length) super(...a); else super(NOW); } static now() { return NOW; } }
  globalThis.Date = Fixed;
}
const PLIST = '/System/Library/CoreServices/SystemVersion.plist', TO = process.env.WL_NFS_PLIST;
// lib/clock.mjs's other files on a Mac (XProtect's and the receipts folder): stat()ed as the test's file too, so "today"
// rests on the times the test gave and never on this machine's own updates. Up to the attack branch of 16 Nov 2026 they
// were the real files, and H11c's control turned REVIEW by itself once any of them was 30 days newer than the list.
// CLOCK: the files lib/clock.mjs's effectiveNow reads for a lower bound on today, on both platforms — the macOS ones
// and, so a Linux runner whose system files are newer than WL_NFS_NOW doesn't drift "today", the Linux ones
// (os-release and the package databases). Their mtime (statSync, which lib/files.mjs mtimeMs reads) is stat()ed as the
// test's file. The content redirect below is macOS-only (the plist the checks read); the Linux files' contents stay real.
const CLOCK = new Set([PLIST, '/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist', '/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist', '/private/var/db/receipts', '/etc/os-release', '/var/lib/dpkg/status', '/var/lib/rpm', '/var/lib/pacman/local', '/var/lib/apk/db/installed']);
const MAC_CONTENT = new Set([PLIST, '/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist', '/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist', '/private/var/db/receipts']);
if (TO) {
  const m = (p) => (CLOCK.has(String(p)) ? TO : p);
  const content = (p) => (MAC_CONTENT.has(String(p)) ? TO : p);
  for (const k of ['statSync', 'lstatSync']) {
    const o = fs[k];
    fs[k] = function (p, ...rest) { return o.call(this, m(p), ...rest); };
  }
  for (const k of ['existsSync', 'openSync', 'readFileSync', 'accessSync']) {
    const o = fs[k];
    fs[k] = function (p, ...rest) { return o.call(this, content(p), ...rest); };
  }
  require('node:module').syncBuiltinESMExports();
}
