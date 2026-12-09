// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// A small, read-only reader for the zip archives OSV publishes (osv-vulnerabilities.storage.googleapis.com/<eco>/all.zip),
// for the maintainer's coverage refresh only: Wardlatch itself never opens an archive. No dependency, no extraction to
// disk, nothing run: each entry is read from the file and inflated in memory.
//
// Whole or nothing: the end record's entry count must equal the entries walked in the central directory, every local
// header must be where the directory says, and every entry must inflate to the size the directory gives. ZIP64 is read
// (its end record and each entry's ZIP64 field); ZIP64 markers without them are refused, not half read.
import { openSync, readSync, fstatSync, closeSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';

const EOCD = 0x06054b50, CEN = 0x02014b50, LOC = 0x04034b50, EOCD64 = 0x06064b50, LOC64 = 0x07064b50;

function readAt(fd, offset, length) {
  const buf = Buffer.alloc(length);
  let got = 0;
  while (got < length) {
    const n = readSync(fd, buf, got, length - got, offset + got);
    if (!n) throw new Error(`zip: short read at ${offset + got}`);
    got += n;
  }
  return buf;
}

/** Every entry of the archive at `path`, in directory order → calls fn(name, Buffer) for each file; returns the count.
 *  Throws (nothing partial) on anything it can't read whole. */
export function eachEntry(path, fn) {
  const fd = openSync(path, 'r');
  try {
    const size = fstatSync(fd).size;
    const tailLen = Math.min(size, 65557);
    const tail = readAt(fd, size - tailLen, tailLen);
    let at = -1;
    for (let i = tail.length - 22; i >= 0; i--) if (tail.readUInt32LE(i) === EOCD) { at = i; break; }
    if (at < 0) throw new Error('zip: no end-of-central-directory record: not a whole archive');
    let total = tail.readUInt16LE(at + 10), cenSize = tail.readUInt32LE(at + 12), cenOff = tail.readUInt32LE(at + 16);
    // ZIP64 (OSV's archives are written so, MEASURED 9 Dec 2026): the locator just before the end record points at the
    // ZIP64 end record, whose counts are the true ones
    const locAt = size - tailLen + at - 20;
    if (locAt >= 0 && readAt(fd, locAt, 4).readUInt32LE(0) === LOC64) {
      const z = readAt(fd, Number(readAt(fd, locAt + 8, 8).readBigUInt64LE(0)), 56);
      if (z.readUInt32LE(0) !== EOCD64) throw new Error('zip: a ZIP64 locator that points at no ZIP64 end record: not a whole archive');
      total = Number(z.readBigUInt64LE(32)); cenSize = Number(z.readBigUInt64LE(40)); cenOff = Number(z.readBigUInt64LE(48));
    } else if (total === 0xffff || cenSize === 0xffffffff || cenOff === 0xffffffff) throw new Error('zip: ZIP64 markers without a ZIP64 end record: not a whole archive');
    if (cenOff + cenSize > size) throw new Error('zip: the central directory runs past the end of the file: not a whole archive');
    const cen = readAt(fd, cenOff, cenSize);
    let p = 0, n = 0;
    while (p < cen.length) {
      if (cen.readUInt32LE(p) !== CEN) throw new Error(`zip: entry ${n + 1} of the central directory is not where it should be`);
      const method = cen.readUInt16LE(p + 10);
      let csize = cen.readUInt32LE(p + 20), usize = cen.readUInt32LE(p + 24);
      const nlen = cen.readUInt16LE(p + 28), xlen = cen.readUInt16LE(p + 30), clen = cen.readUInt16LE(p + 32);
      let loc = cen.readUInt32LE(p + 42);
      const name = cen.toString('utf8', p + 46, p + 46 + nlen);
      // a ZIP64 extra field (id 1) holds, in this order, the sizes and offset whose 32-bit fields are all ones
      if (usize === 0xffffffff || csize === 0xffffffff || loc === 0xffffffff) {
        let x = p + 46 + nlen, found = false;
        while (x + 4 <= p + 46 + nlen + xlen) {
          const id = cen.readUInt16LE(x), len = cen.readUInt16LE(x + 2);
          if (id === 1) {
            let q = x + 4;
            if (usize === 0xffffffff) { usize = Number(cen.readBigUInt64LE(q)); q += 8; }
            if (csize === 0xffffffff) { csize = Number(cen.readBigUInt64LE(q)); q += 8; }
            if (loc === 0xffffffff) { loc = Number(cen.readBigUInt64LE(q)); q += 8; }
            found = true; break;
          }
          x += 4 + len;
        }
        if (!found) throw new Error(`zip: ${name}: ZIP64 sizes without the ZIP64 field: not read`);
      }
      p += 46 + nlen + xlen + clen;
      n++;
      if (name.endsWith('/')) continue;
      const lh = readAt(fd, loc, 30);
      if (lh.readUInt32LE(0) !== LOC) throw new Error(`zip: ${name}: no local header where the directory says`);
      const start = loc + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
      const raw = readAt(fd, start, csize);
      const data = method === 0 ? raw : method === 8 ? inflateRawSync(raw) : null;
      if (!data) throw new Error(`zip: ${name}: compression method ${method}, which this reader does not read`);
      if (data.length !== usize) throw new Error(`zip: ${name}: inflated to ${data.length} bytes, the directory says ${usize}`);
      fn(name, data);
    }
    if (n !== total) throw new Error(`zip: the end record says ${total} entries and the directory holds ${n}: not a whole archive`);
    return n;
  } finally { closeSync(fd); }
}
