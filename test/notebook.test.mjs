// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The notebook (--notebook <file>): a local record of what the last run measured in the system CA bundle, so a later
// run can say "you had 126 certificates and neither withdrawn root; now you have 128 and both are back". Off unless the
// flag is given. THE RULE these tests hold it to: the notebook can raise an alarm and can never silence one. The live
// measurement decides every verdict; the notebook only ever adds a REVIEW warning. A missing, corrupt, forged,
// newer-version, linked or unreadable notebook is "no history", never an error, a crash or a different verdict.
// Every run here is offline: the system bundle is a fixture the command is shown in place of /etc/ssl/cert.pem (a
// --require stand-in), never the bundle of the machine running the tests.
import './support/no-real-home.cjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, statSync, lstatSync, symlinkSync, linkSync, chmodSync, readlinkSync, realpathSync, openSync, closeSync, fstatSync, constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, X509Certificate } from 'node:crypto';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const LIB = join(ROOT, 'lib', 'notebook.mjs');
// Apple's shipped /etc/ssl/cert.pem (test/support/fixtures/README.md): 128 certificates, both withdrawn roots
const APPLE = join(ROOT, 'test', 'support', 'fixtures', 'macos-27.2-cert.pem');
// the withdrawn roots, read from the incident, never typed from memory
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'emudhra-2026-10.json'), 'utf8'));
const ROOTS = INC.distrustedRoots;
const FPS = ROOTS.map((r) => r.sha256);
const SYSTEM = '/etc/ssl/cert.pem';
let dir, home, n = 0;

const ownEnv = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(XDG_[A-Z_]+|GOENV|GOTOOLCHAIN)$/.test(k)));
/** Run the CLI → { code, signal, out, err }. HOME is the tests' own empty folder; PATH an empty one unless given. */
const run = (args, { env = {}, pre = [], cwd } = {}) => {
  const r = spawnSync(process.execPath, [...pre.flatMap((p) => ['--require', p]), BIN, ...args], {
    encoding: 'utf8', timeout: 120000, cwd, maxBuffer: 64 * 1024 * 1024,
    env: { ...ownEnv(), HOME: home, PATH: join(dir, 'empty-path'), GOENV: join(dir, 'no-goenv'), GOTOOLCHAIN: '', ...env },
  });
  return { code: r.status, signal: r.signal, out: r.stdout, err: r.stderr };
};
const TRUST = () => ['--incident', 'emudhra-2026-10', '--json', '--no-containers', '--paths', join(dir, 'nothing-here')];
const rows = (r) => { try { return JSON.parse(r.out).results; } catch { assert.fail(`not JSON (exit ${r.code}, signal ${r.signal}): ${r.err.slice(0, 2000)}`); } };
const live = (r) => rows(r).filter((x) => x.kind !== 'notebook');
const warnings = (r) => rows(r).filter((x) => x.kind === 'notebook');
const book = (r) => JSON.parse(r.out).notebook;
// What a path holds, for the unchanged-checks below, read in its own function so a stat in the caller never gates a
// read of the same path (CodeQL js/file-system-race). One descriptor classifies it: O_NOFOLLOW makes a symlink error,
// so its target is read with readlink instead; O_NONBLOCK makes a FIFO return at once rather than block for a writer;
// a folder or FIFO has no content to compare (null); a file this user cannot read (chmod 000, not root) reads as null.
const contentOf = (p) => {
  let fd;
  try { fd = openSync(p, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW); }
  catch (e) { if (e.code === 'ELOOP') { try { return readlinkSync(p); } catch { return null; } } return null; }
  try { return fstatSync(fd).isFile() ? readFileSync(fd, 'utf8') : null; } finally { closeSync(fd); }
};
const pre = (name, body) => { const p = join(dir, `${name}-${n++}.cjs`); writeFileSync(p, body); return p; };
const fp = (pem) => new X509Certificate(pem).fingerprint256;   // an implementation other than the one under test
const sha = (buf) => createHash('sha256').update(buf).digest('hex');

// the system's runtimes and bundles hidden, and no test host answers (as test/cli.test.mjs's offline stand-in)
let OFFLINE;
/** A stand-in that shows the command `file` wherever it looks for /etc/ssl/cert.pem, or for the system bundle `from`
 *  (null: nothing there). Stand-ins for different names can be given together. */
const bundleAt = (file, from = SYSTEM) => pre('bundle', `const fs = require('node:fs');
const FROM = ${JSON.stringify(from)}, TO = ${JSON.stringify(file)};
for (const k of ['statSync', 'lstatSync', 'openSync', 'realpathSync', 'existsSync', 'readFileSync']) {
  const o = fs[k];
  fs[k] = function (p, ...a) {
    if (String(p) !== FROM) return o.call(this, p, ...a);
    if (TO === null) { if (k === 'existsSync') return false; throw Object.assign(new Error('hidden by the test'), { code: 'ENOENT' }); }
    return o.call(this, TO, ...a);
  };
}
require('node:module').syncBuiltinESMExports();
`);

/** Apple's bundle with the PEM blocks of the withdrawn roots taken out. Their text (the "=== " line, the decoded
 *  certificate and the "SHA256 Fingerprint=" line Apple prints above each block) is LEFT IN: a check that reads names or
 *  fingerprint lines instead of the certificates would still find both roots here. */
const withoutRootBlocks = (text) => text.replace(/-----BEGIN CERTIFICATE-----\n[\s\S]*?-----END CERTIFICATE-----\n/g, (b) => (FPS.includes(fp(b)) ? '' : b));
let FIXED, appleBuf;

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'wardlatch-notebook-'));
  home = mkdtempSync(join(tmpdir(), 'wardlatch-notebook-home-'));
  mkdirSync(join(dir, 'empty-path'));
  OFFLINE = pre('offline', `const fs = require('node:fs'), tls = require('node:tls'), { EventEmitter } = require('node:events');
const exists = fs.existsSync;
fs.existsSync = (p) => !/^\\/(usr|etc|opt|bin)\\//.test(String(p)) && exists(p);
const stat = fs.statSync;
fs.statSync = (p, ...o) => { if (/^\\/(usr|etc|opt|bin)\\//.test(String(p))) throw Object.assign(new Error('hidden by the test'), { code: 'ENOENT' }); return stat(p, ...o); };
tls.connect = () => { const s = new EventEmitter(); s.end = s.destroy = () => {}; process.nextTick(() => s.emit('error', new Error('offline'))); return s; };
require('node:module').syncBuiltinESMExports();
`);
  appleBuf = readFileSync(APPLE);
  FIXED = join(dir, 'fixed-cert.pem');
  writeFileSync(FIXED, withoutRootBlocks(appleBuf.toString('utf8')));
});
after(() => { rmSync(dir, { recursive: true, force: true }); rmSync(home, { recursive: true, force: true }); });

/** A notebook that says everything was fine: Apple's own digest, recorded with neither root. A lie, on purpose. */
const allFine = (over = {}) => {
  const rec = { at: '2026-10-29T12:00:00.000Z', sha256: sha(appleBuf), size: appleBuf.length, certificates: 128, checked: FPS, present: [] };
  return `${JSON.stringify({ format: 'wardlatch-notebook', version: 1, about: 'forged by the test', entries: [{ incident: 'emudhra-2026-10', path: SYSTEM, last: rec, clean: rec }], ...over }, null, 1)}\n`;
};
const folder = (name) => { const d = join(dir, `${name}-${n++}`); mkdirSync(d, { recursive: true }); return d; };

// ---------------------------------------------------------------------------------------------------------------------
// the measurement: certificates by their own bytes, with a completeness gate

test('the bundle is measured by each certificate\'s own bytes: 128 and both roots in Apple\'s, 126 and neither with the blocks gone', async () => {
  const { measureBundle } = await import(LIB);
  const apple = measureBundle(APPLE, ROOTS);
  assert.equal(apple.measured, true);
  assert.equal(apple.certificates, 128); assert.equal(apple.complete, true);
  assert.equal(apple.sha256, sha(appleBuf)); assert.equal(apple.size, appleBuf.length);
  assert.deepEqual(apple.present, FPS);
  assert.deepEqual(apple.checked, FPS);
  // the fixed copy still carries both roots' names and "SHA256 Fingerprint=" lines: only the certificates are gone
  const text = readFileSync(FIXED, 'utf8');
  for (const f of FPS) assert.ok(text.includes(f), 'the test copy keeps the fingerprint text');
  const fixed = measureBundle(FIXED, ROOTS);
  assert.equal(fixed.certificates, 126); assert.equal(fixed.complete, true); assert.deepEqual(fixed.present, []);
  // and the other way round: no name line, no fingerprint line, the certificates kept
  const bare = join(dir, 'bare.pem');
  writeFileSync(bare, appleBuf.toString('utf8').split('\n').filter((l) => !/^(===|###) |Fingerprint=/.test(l)).join('\n'));
  assert.deepEqual(measureBundle(bare, ROOTS).present, FPS);
  // Windows line ends read the same
  const crlf = join(dir, 'crlf.pem'); writeFileSync(crlf, appleBuf.toString('utf8').replace(/\n/g, '\r\n'));
  const c = measureBundle(crlf, ROOTS);
  assert.equal(c.complete, true); assert.equal(c.certificates, 128); assert.deepEqual(c.present, FPS);
});

test('completeness gate: one certificate that can\'t be read makes the scan incomplete; a root found is still found', async () => {
  // A passing positive control is not enough (a scan that decoded 1 of 128 once still "found" the first root): "found"
  // is valid from a partial scan, "absent" is not.
  const { measureBundle } = await import(LIB);
  const broken = join(dir, 'broken.pem');
  writeFileSync(broken, `${appleBuf.toString('utf8')}\n-----BEGIN CERTIFICATE-----\nnot base64 at all !!\n-----END CERTIFICATE-----\n`);
  const b = measureBundle(broken, ROOTS);
  assert.equal(b.certificates, 129); assert.equal(b.complete, false); assert.deepEqual(b.present, FPS);
  // a fixed bundle with an unreadable block is NOT a clean reading: it can't say the roots are absent
  const fixedBroken = join(dir, 'fixed-broken.pem');
  writeFileSync(fixedBroken, `${readFileSync(FIXED, 'utf8')}-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n`);
  const f = measureBundle(fixedBroken, ROOTS);
  assert.equal(f.complete, false); assert.deepEqual(f.present, []);
  // a block whose base64 decodes but is not one whole DER certificate is unreadable too
  const torn = join(dir, 'torn.pem');
  const body = readFileSync(FIXED, 'utf8').match(/-----BEGIN CERTIFICATE-----\n([\s\S]*?)-----END CERTIFICATE-----/)[1];
  writeFileSync(torn, `${readFileSync(FIXED, 'utf8')}-----BEGIN CERTIFICATE-----\n${body.slice(0, Math.floor(body.length / 2) & ~3)}\n-----END CERTIFICATE-----\n`);
  assert.equal(measureBundle(torn, ROOTS).complete, false);
  // a kind of block it does not decode is counted and makes the scan incomplete
  const trusted = join(dir, 'trusted.pem');
  writeFileSync(trusted, `${readFileSync(FIXED, 'utf8')}-----BEGIN TRUSTED CERTIFICATE-----\n${body}-----END TRUSTED CERTIFICATE-----\n`);
  assert.equal(measureBundle(trusted, ROOTS).complete, false);
  // nothing there, a folder: not measured, never "clean"
  assert.equal(measureBundle(join(dir, 'no-such.pem'), ROOTS).measured, false);
  assert.equal(measureBundle(dir, ROOTS).measured, false);
});

test('completeness gate: a block holding a certificate and more bytes after it is not one whole certificate', async () => {
  // A withdrawn root written with bytes after it is fingerprinted with those bytes, so it is not recognised. With the
  // DER length check loosened to accept trailing bytes (round 1's checker's mutant K1b, which survived two rounds), that
  // block counted as decoded, the scan called itself complete, and a bundle still holding the root read as clean.
  const { measureBundle } = await import(LIB);
  const block = appleBuf.toString('utf8').match(/-----BEGIN CERTIFICATE-----\n[\s\S]*?-----END CERTIFICATE-----\n/g).find((b) => fp(b) === FPS[0]);
  const der = Buffer.from(block.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
  const padded = Buffer.concat([der, Buffer.from([0x05, 0x00])]).toString('base64').match(/.{1,64}/g).join('\n');
  const hidden = join(dir, `trailing-${n++}.pem`);
  writeFileSync(hidden, `${readFileSync(FIXED, 'utf8')}-----BEGIN CERTIFICATE-----\n${padded}\n-----END CERTIFICATE-----\n`);
  const m = measureBundle(hidden, ROOTS);
  assert.equal(m.certificates, 127);
  assert.equal(m.complete, false, 'the padded root is not decoded, so the scan is not complete');
  assert.deepEqual(m.present, []);
  // the control: the same root without the extra bytes is decoded and found
  const plain = join(dir, `plain-${n++}.pem`);
  writeFileSync(plain, `${readFileSync(FIXED, 'utf8')}${block}`);
  const c = measureBundle(plain, ROOTS);
  assert.equal(c.complete, true); assert.deepEqual(c.present, [FPS[0]]);
});

/** The fixed bundle with one more block that is not a certificate: 127 BEGIN lines, 126 decoded, neither root. */
const brokenCopy = () => { const p = join(dir, `fixed-broken-${n++}.pem`); writeFileSync(p, `${readFileSync(FIXED, 'utf8')}-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n`); return p; };

test('completeness gate, recording side: an incomplete scan is never written down, so it can never be the "then" of a warning', async () => {
  // The test above holds measureBundle() to the gate. This one holds what is RECORDED to it, in the library
  // (nextEntries) and in the command (no notebook written): with either gate gone, a scan that decoded 126 of 127
  // blocks was recorded as clean, and a later run said "this file held 127 certificates and neither withdrawn root",
  // which no run ever established (the checker's mutant K3).
  const { measureBundle, nextEntries } = await import(LIB);
  const ID = 'emudhra-2026-10', B = join(folder('gate-lib'), 'cert.pem');
  writeFileSync(B, readFileSync(FIXED));
  const complete = measureBundle(B, ROOTS);
  assert.equal(complete.complete, true);
  const before = nextEntries(null, [{ incident: ID, roots: ROOTS, m: complete }], new Date('2026-10-27T09:30:00.000Z'));
  assert.equal(before.length, 1); assert.equal(before[0].clean.certificates, 126);
  writeFileSync(B, readFileSync(brokenCopy()));
  const partial = measureBundle(B, ROOTS);
  assert.equal(partial.measured, true); assert.equal(partial.complete, false); assert.deepEqual(partial.present, []);
  // an incomplete reading changes nothing: not the last reading, not the clean one, and it adds no entry
  assert.deepEqual(nextEntries(before, [{ incident: ID, roots: ROOTS, m: partial }], new Date('2026-10-31T09:30:00.000Z')), before);
  assert.deepEqual(nextEntries(null, [{ incident: ID, roots: ROOTS, m: partial }], new Date('2026-10-31T09:30:00.000Z')), []);

  // the command: a first run that can't decode every block writes no notebook at all
  const d = folder('gate-cli'), nb = join(d, 'notebook.json');
  const broken = bundleAt(brokenCopy()), apple = bundleAt(APPLE);
  const r1 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, broken] });
  assert.equal(book(r1).written, false, 'an incomplete scan is not written');
  // and the run says why, truly: the bundle WAS measured, just not completely ("nothing it records was measured" was
  // the reason given here before, and is the reason only when nothing was)
  assert.match(book(r1).why, /^the system CA bundle was measured, but not completely\b/);
  assert.doesNotMatch(book(r1).why, /nothing it records was measured/);
  const said = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, broken] });
  assert.match(said.out, /^Notebook: no history: there was no notebook there yet; not updated: the system CA bundle was measured, but not completely\b/m);
  assert.deepEqual(readdirSync(d), [], 'no notebook, and no temporary file');
  assert.deepEqual(warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] })), [], 'so Apple\'s bundle later is not called "put back"');
  // with a complete clean reading already there, an incomplete run leaves the notebook exactly as it was, and the
  // warning that follows names the complete reading's 126, never the incomplete scan's 127
  const d2 = folder('gate-cli-kept'), nb2 = join(d2, 'notebook.json');
  assert.equal(book(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, bundleAt(FIXED)] })).written, true);
  const kept = readFileSync(nb2);
  const r3 = run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, broken] });
  assert.equal(book(r3).written, false);
  assert.deepEqual(readFileSync(nb2), kept, 'byte for byte as it was');
  assert.deepEqual(readdirSync(d2), ['notebook.json']);
  const w = warnings(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, apple] }));
  assert.equal(w.length, 1);
  assert.equal(w[0].then.certificates, 126);
  assert.match(w[0].reason, /\bheld 126 certificates\b/);
});

test('nothing measured, nothing written: with no system CA bundle there, no notebook is made, and one already there is left as it was', () => {
  // With the check before the write gone (the checker's mutant K35), a run that measured nothing still made a notebook.
  const d = folder('nothing'), nb = join(d, 'notebook.json');
  const gone = bundleAt(null);
  const bare = run(TRUST(), { pre: [OFFLINE, gone] });
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, gone] });
  assert.equal(r.code, bare.code); assert.deepEqual(live(r), live(bare));
  assert.equal(book(r).written, false);
  assert.match(book(r).why, /^nothing it records was measured in this run\b/);
  assert.deepEqual(readdirSync(d), [], 'no notebook, and no temporary file');
  // a notebook from an earlier run is not touched by a run that measured nothing
  assert.equal(book(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] })).written, true);
  const kept = contentOf(nb), mtime = lstatSync(nb).mtimeMs;
  const again = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, gone] });
  assert.equal(book(again).history, 'used'); assert.equal(book(again).written, false);
  assert.equal(contentOf(nb), kept); assert.equal(lstatSync(nb).mtimeMs, mtime, 'not rewritten, even with the same bytes');
  assert.deepEqual(readdirSync(d), ['notebook.json']);
});

test('a bundle that is there but can\'t be read was not measured: the reason says so, not "measured, but not completely"', () => {
  // The two reasons are chosen by what was MEASURED. Chosen by what was listed (round 2's checker's mutant X18), a
  // bundle that is there but can't be read (no permission, or over the 8 MB cap) was called "measured, but not
  // completely", which is false: none of it was read. Only the two ends were tested.
  const cases = [['larger than the 8 MB cap', (p) => writeFileSync(p, Buffer.concat([appleBuf, Buffer.alloc(8 * 1024 * 1024)]))]];
  // (root reads a mode-000 file, so that case means something only for another account)
  if (process.getuid?.() !== 0) cases.push(['not readable (mode 000)', (p) => { writeFileSync(p, appleBuf); chmodSync(p, 0o000); }]);
  for (const [name, make] of cases) {
    const b = join(dir, `unmeasurable-${n++}.pem`);
    make(b);
    const d = folder('unmeasurable'), nb = join(d, 'notebook.json');
    try {
      const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(b)] });
      assert.equal(book(r).written, false, name);
      assert.match(book(r).why, /^nothing it records was measured in this run\b/, `${name}: ${book(r).why}`);
      assert.doesNotMatch(book(r).why, /measured, but not completely/, name);
      assert.deepEqual(warnings(r), [], name);
      assert.deepEqual(readdirSync(d), [], `${name}: no notebook, and no temporary file`);
    } finally { chmodSync(b, 0o600); }
  }
});

test('completeness gate: a bundle holding no certificate at all is not a clean reading, so no run manufactures a "fixed then"', async () => {
  // "Found is valid from a partial scan; absent is not." A scan that decoded NOTHING cannot say a withdrawn root is
  // absent, and `complete` said it could: `decoded === certificates` is true at 0 === 0. The reading was written down
  // as clean, with "0 certificates and neither withdrawn root", and the next run over a normal bundle then said "it was
  // fixed then, and something has put them back since: apply the fix again" — a tampering warning about a machine
  // nobody had touched. It needs no attacker: /etc/ssl/cert.pem is empty or half-written for a moment during a macOS
  // update, which is the one moment this notebook exists to watch.
  const { measureBundle, nextEntries, compareWithNotebook } = await import(LIB);
  const ID = 'emudhra-2026-10';
  const shapes = {
    'an empty file': '',
    // Apple prints a "=== " name line and a "SHA256 Fingerprint=" line above each block: a copy can keep those after
    // the certificates are gone, and both withdrawn roots are named in this text
    'only Apple\'s name and fingerprint lines': ROOTS.map((r) => `=== ${r.name}\nSHA256 Fingerprint=${r.sha256}\n`).join(''),
    'a captive portal\'s HTML': '<html><body>404 not found</body></html>\n',
  };
  for (const [name, text] of Object.entries(shapes)) {
    const B = join(folder('no-certs'), 'cert.pem');
    writeFileSync(B, text);
    const m = measureBundle(B, ROOTS);
    assert.equal(m.measured, true, `${name}: it was read`);
    assert.equal(m.certificates, 0, name);
    assert.deepEqual(m.present, [], name);
    assert.equal(m.complete, false, `${name}: nothing was decoded, so nothing is established as absent`);
    // so it is never written down, and can never be the "then" of a warning
    assert.deepEqual(nextEntries(null, [{ incident: ID, roots: ROOTS, m }], new Date('2026-10-27T09:30:00.000Z')), [], name);
    const kept = nextEntries(null, [{ incident: ID, roots: ROOTS, m: measureBundle(FIXED, ROOTS) }], new Date('2026-10-27T09:30:00.000Z'));
    assert.deepEqual(nextEntries(kept, [{ incident: ID, roots: ROOTS, m }], new Date('2026-10-31T09:30:00.000Z')), kept, `${name}: a real clean reading is left as it was`);
    // and a reading of it raises nothing on its own: there is no root in it to find
    assert.deepEqual(compareWithNotebook(kept, [{ incident: ID, roots: ROOTS, m }]), [], name);
  }

  // the line is at none, not at few: a bundle holding exactly ONE certificate was read whole, and is recorded. (With
  // the gate at `certificates > 1` every test above still passed: nothing held the smallest bundle that is complete.)
  const oneBlock = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\n/.exec(readFileSync(FIXED, 'utf8'))[0];
  const ONE = join(folder('one-cert'), 'cert.pem');
  writeFileSync(ONE, oneBlock);
  const one = measureBundle(ONE, ROOTS);
  assert.equal(one.certificates, 1, 'one certificate');
  assert.equal(one.complete, true, 'read whole, so a withdrawn root absent from it is absent');
  assert.equal(nextEntries(null, [{ incident: ID, roots: ROOTS, m: one }], new Date('2026-10-27T09:30:00.000Z')).length, 1, 'and it is recorded');

  // the command: a first run over a bundle with no certificate in it writes no notebook, says why truly, and a later
  // run over Apple's bundle (both roots in it) is then not called "put back"
  const d = folder('no-certs-cli'), nb = join(d, 'notebook.json');
  const bare = join(dir, `no-certs-${n++}.pem`);
  writeFileSync(bare, '');
  const empty = bundleAt(bare), apple = bundleAt(APPLE);
  const r1 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, empty] });
  assert.equal(book(r1).written, false, 'nothing decoded, nothing recorded');
  assert.deepEqual(readdirSync(d), [], 'no notebook, and no temporary file');
  // the reason is this case's own: it WAS read, so "nothing it records was measured" is false; every block in it was
  // decoded, so "not every block could be decoded" is false too
  assert.match(book(r1).why, /^the system CA bundle was read, but it holds no certificate at all\b/, book(r1).why);
  assert.doesNotMatch(book(r1).why, /nothing it records was measured/);
  assert.doesNotMatch(book(r1).why, /not every block in it could be decoded/);
  assert.deepEqual(warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] })), [], 'so Apple\'s bundle later is not called "put back"');
  // with a real clean reading already recorded, a run over a bundle with no certificate leaves it exactly as it was
  const d2 = folder('no-certs-kept'), nb2 = join(d2, 'notebook.json');
  assert.equal(book(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, bundleAt(FIXED)] })).written, true);
  const kept = readFileSync(nb2);
  assert.equal(book(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, empty] })).written, false);
  assert.deepEqual(readFileSync(nb2), kept, 'byte for byte as it was');
  const w = warnings(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, apple] }));
  assert.equal(w.length, 1, 'the real clean reading still warns');
  assert.equal(w[0].then.certificates, 126, 'and names 126, never the 0 of a scan that decoded nothing');

  // the reason is chosen over EVERY bundle, not any one of them: with one bundle holding no certificate and one beside
  // it that could not be decoded whole, "it holds no certificate at all" is false of the second, so the run says the
  // one thing true of both. (With `some` for `every` the run said "no certificate at all" of a bundle that held 127.)
  const DISTRO = '/etc/ssl/certs/ca-certificates.crt';
  const d3 = folder('no-certs-mixed'), nb3 = join(d3, 'notebook.json');
  const r3 = run([...TRUST(), '--notebook', nb3], { pre: [OFFLINE, bundleAt(bare, DISTRO), bundleAt(brokenCopy())] });
  assert.equal(book(r3).written, false, JSON.stringify(book(r3)));
  assert.match(book(r3).why, /^the system CA bundle was measured, but not completely\b/, book(r3).why);
  assert.doesNotMatch(book(r3).why, /holds no certificate at all/);
  assert.deepEqual(readdirSync(d3), [], 'and neither of them is recorded');
});

// ---------------------------------------------------------------------------------------------------------------------
// (a) fixed, then put back

test('(a) a bundle fixed and then put back gets a REVIEW warning naming both counts, the date and the roots', () => {
  const nb = join(folder('a'), 'notebook.json');
  const fixed = bundleAt(FIXED), apple = bundleAt(APPLE);
  const r1 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, fixed] });
  assert.equal(r1.code, 2, r1.err);
  assert.deepEqual(warnings(r1), [], 'a first run has nothing to compare with');
  assert.equal(book(r1).history, 'none'); assert.equal(book(r1).written, true);
  const saved = JSON.parse(readFileSync(nb, 'utf8'));
  const day = saved.entries[0].clean.at.slice(0, 10);
  assert.equal(saved.entries[0].clean.certificates, 126);

  const r2 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
  const w = warnings(r2);
  assert.equal(w.length, 1, r2.out);
  assert.equal(w[0].status, 'REVIEW');
  assert.equal(w[0].path, SYSTEM);
  assert.match(w[0].reason, /\b126 certificates\b/);
  assert.match(w[0].reason, /\b128\b/);
  assert.ok(w[0].reason.includes(day), `the date of the clean reading (${day}) is named`);
  for (const r of ROOTS) assert.ok(w[0].reason.includes(r.name), `${r.name} is named`);
  assert.match(w[0].reason, /both are back/);
  // the "then" count is the notebook's and the "now" count this run's, each where it belongs, and "neither" because the
  // clean reading looked for both roots (round 1's checker's mutants K41 and K42 survived: the counts were asserted
  // only with this one 126/128 pair, and no wording of what was absent then was asserted at all)
  assert.ok(w[0].reason.startsWith(`the notebook recorded that on ${day} (UTC) this file held 126 certificates and neither withdrawn root; this run measured 128, and both are back: `), w[0].reason);
  // and what follows from the record is said to follow from it: "It was fixed then, and something has put them back
  // since" stated as fact what only the notebook says (rounds 1 and 2, wording item 3); so did the docs' example
  assert.ok(w[0].reason.includes('. By that record, it was fixed then, and something has put them back since: apply the fix again'), w[0].reason);
  assert.doesNotMatch(w[0].reason, /\bIt was fixed then\b/);
  const example = readFileSync(join(ROOT, 'docs', 'NOTEBOOK.md'), 'utf8').replace(/\s+/g, ' ');
  assert.ok(example.includes('G3. By that record, it was fixed then, and something has put them back since: apply the fix again.'), 'docs/NOTEBOOK.md\'s example');
  assert.doesNotMatch(example, /\bIt was fixed then\b/);
  assert.deepEqual(w[0].then.certificates, 126); assert.deepEqual(w[0].now.certificates, 128);
  // the warning is added, and nothing else moves: the same rows and exit code as the same run with no notebook
  const bare = run(TRUST(), { pre: [OFFLINE, apple] });
  assert.deepEqual(live(r2), live(bare)); assert.equal(r2.code, bare.code);
  // in the text output too
  const text = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, apple] });
  // the row's own line says whose "fixed" it is, as the sentence under it does ("was fixed, and is not now" stated the
  // notebook's record as fact, the same fault as wording item 3)
  assert.match(text.out, /^REVIEW {3}\/etc\/ssl\/cert\.pem: the notebook recorded it fixed, and it is not now$/m);
  assert.doesNotMatch(text.out, /\bwas fixed, and is not now\b/);
  assert.match(readFileSync(join(ROOT, 'docs', 'NOTEBOOK.md'), 'utf8'), /^ {4}REVIEW {3}\/etc\/ssl\/cert\.pem: the notebook recorded it fixed, and it is not now$/m, 'and the docs\' example');
  assert.match(text.out, /126 certificates/);
  // with the fix under it (the row's `fix`, and its own "fix:" line), and on a Mac, Apple's sentence and the advice to
  // check again after each update: round 2's checker removed the fix (mutant X21), and then Apple's sentence (X22),
  // and every test passed
  const MAC = process.platform === 'darwin', LINUX = process.platform === 'linux';
  const fix = MAC ? INC.fixes['curl:/usr/bin/curl:darwin'] : LINUX ? INC.fixes['curl:linux'] : undefined;
  assert.equal(w[0].fix, fix, 'the fix for this system, from the incident file');
  if (fix) assert.ok(text.out.split('\n').some((l) => l.trim() === `fix: ${fix}`), `the fix on its own line: ${text.out}`);
  const appleSays = 'Apple says "A macOS software update can replace /etc/ssl/cert.pem with Apple\'s version" (support.apple.com/en-us/149555), so check again after each update';
  assert.ok(w[0].reason.endsWith(MAC ? `apply the fix again. ${appleSays}` : 'apply the fix again'), w[0].reason);

  // still put back at the next run: the warning repeats (the clean reading is kept until the file is clean again)
  const r3 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
  assert.equal(warnings(r3).length, 1, 'one warning is not enough: a run nobody read must not use it up');
  // fixed again: quiet
  const r4 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, fixed] });
  assert.deepEqual(warnings(r4), []);
});

test('(a) the date in the warning is the one the notebook recorded, not the date of this run', () => {
  // The test above makes both runs on one day, so it can't tell the recorded date from today's: a warning that printed
  // today's date passed it (the checker's mutant K4). Here the clean reading is a real one, moved to a day in the past.
  const nb = join(folder('dated'), 'notebook.json');
  assert.equal(book(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] })).written, true);
  const THEN = '2026-10-27T09:30:00.000Z', day = THEN.slice(0, 10);
  const today = new Date().toISOString().slice(0, 10);
  assert.notEqual(day, today, 'the recorded day must not be today, or this test proves nothing');
  const j = JSON.parse(readFileSync(nb, 'utf8'));
  assert.equal(j.entries.length, 1);
  j.entries[0].last.at = THEN; j.entries[0].clean.at = THEN;
  writeFileSync(nb, `${JSON.stringify(j, null, 1)}\n`);   // the same file, still 0600
  // the text output first, while the notebook's last reading is still that day too: the warning and the notebook's own
  // line both name it
  const text = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE)] });
  assert.match(text.out, new RegExp(`the notebook recorded that on ${day} \\(UTC\\) this file held 126 certificates`));
  assert.match(text.out, new RegExp(`^Notebook: compared with what it recorded on ${day} \\(UTC\\);`, 'm'));
  // that run recorded today's reading as the last one, and kept the clean reading of that day: the warning still names it
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE)] });
  const w = warnings(r);
  assert.equal(w.length, 1, r.out);
  assert.equal(w[0].then.at, THEN);
  assert.ok(w[0].reason.includes(`on ${day} (UTC)`), `the recorded day is named: ${w[0].reason}`);
  assert.ok(!w[0].reason.includes(today), `today's date is not named: ${w[0].reason}`);
});

test('the fix printed under a Mac\'s warning is current: it names Apple\'s 9 Nov 2026 releases that remove the roots', () => {
  // History: through 31 Oct no macOS release had updated /etc/ssl/cert.pem (the newest then, 27.2/26.7.2/15.8.2, shipped
  // 26 Oct, still held both withdrawn roots — MEASURED on 27.2 (26B123)). The incident data has since advanced: Apple
  // shipped 27.2.1, 26.7.3 and 15.8.3 on 9 Nov 2026 (support.apple.com/en-us/149555) which remove the roots, so the
  // current fix text says to update macOS. This test is reconciled to that current data (forward-port, 8 Dec 2026);
  // the notebook prints whatever lib/incidents/emudhra-2026-10.json holds, so the printed line stays current with it.
  const fix = INC.fixes['curl:/usr/bin/curl:darwin'];
  assert.doesNotMatch(fix, /27\.0\.1|26\.7\.1|15\.8\.1|28 Sep/, fix);
  assert.ok(fix.includes('Apple says macOS 27.2.1, 26.7.3 and 15.8.3, released on 9 Nov 2026, remove the withdrawn roots from that file'), fix);
  // and on a Mac, that is the line printed under the warning
  if (process.platform === 'darwin') {
    const nb = join(folder('fix-text'), 'notebook.json');
    assert.equal(book(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] })).written, true);
    const text = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE)] }).out;
    assert.ok(text.split('\n').some((l) => l.trim() === `fix: ${fix}`), text);
  }
});

test('(a) a bundle that was never fixed gets no "put back" warning: the notebook does not invent a history', () => {
  const nb = join(folder('never'), 'notebook.json');
  const apple = bundleAt(APPLE);
  for (let i = 0; i < 3; i++) {
    const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
    assert.deepEqual(warnings(r), [], `run ${i + 1}`);
  }
  // one root back is named alone
  const one = join(dir, 'one-root.pem');
  writeFileSync(one, appleBuf.toString('utf8').replace(/-----BEGIN CERTIFICATE-----\n[\s\S]*?-----END CERTIFICATE-----\n/g, (b) => (fp(b) === FPS[1] ? '' : b)));
  const nb2 = join(folder('one'), 'notebook.json');
  run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, bundleAt(FIXED)] });
  const w = warnings(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, bundleAt(one)] }));
  assert.equal(w.length, 1);
  assert.ok(w[0].reason.includes(ROOTS[0].name)); assert.ok(!w[0].reason.includes(ROOTS[1].name));
  assert.match(w[0].reason, /\bis back\b/);
  // a pair other than 126/128: then 126, now 127, each from its own reading (K41 took "then" from now - 2)
  assert.equal(w[0].then.certificates, 126); assert.equal(w[0].now.certificates, 127);
  assert.ok(w[0].reason.includes(`this file held 126 certificates and neither withdrawn root; this run measured 127, and ${ROOTS[0].name} is back. `), w[0].reason);
  assert.ok(w[0].reason.includes('. By that record, it was fixed then, and something has put it back since: apply the fix again'), w[0].reason);
});

// ---------------------------------------------------------------------------------------------------------------------
// comparing: each bundle with its own record

/** A reading as the notebook holds one. */
const reading = (over = {}) => ({ at: '2026-10-27T09:30:00.000Z', sha256: '0'.repeat(64), size: 1, certificates: 126, checked: FPS, present: [], ...over });

test('a bundle is compared with its own file\'s record, never another file\'s or another incident\'s', async () => {
  // On Linux more than one bundle file can be measured. Matched by incident alone (the checker's mutant K2), a bundle
  // took the first entry for the incident: another file's, with no clean reading, so a real revert gave no warning; or
  // another file's clean reading, so a bundle never fixed was called "put back".
  const { measureBundle, compareWithNotebook } = await import(LIB);
  const ID = 'emudhra-2026-10', OTHER = '/etc/ssl/certs/ca-certificates.crt';
  const now = [{ incident: ID, roots: ROOTS, m: { ...measureBundle(APPLE, ROOTS), path: SYSTEM } }];
  assert.deepEqual(now[0].m.present, FPS);
  const clean = reading();
  // another file's entry comes first, and has no clean reading: this file's own clean reading still warns
  const w = compareWithNotebook([
    { incident: ID, path: OTHER, last: reading({ certificates: 128, present: FPS }), clean: null },
    { incident: ID, path: SYSTEM, last: clean, clean },
  ], now);
  assert.equal(w.length, 1);
  assert.equal(w[0].path, SYSTEM); assert.equal(w[0].then, clean); assert.deepEqual(w[0].back, FPS);
  // only another file was ever clean: this file, never recorded, gets no warning
  assert.deepEqual(compareWithNotebook([{ incident: ID, path: OTHER, last: clean, clean }], now), []);
  // nor from this file's record under another incident
  assert.deepEqual(compareWithNotebook([{ incident: 'another-incident', path: SYSTEM, last: clean, clean }], now), []);
});

test('a root the clean reading did not look for is never called "back"', async () => {
  // An incident can gain a root after a notebook was written. A clean reading that looked for one root says nothing
  // about the other, so the other is not "back", however present it is now. With `back` taken from what is present
  // alone (the checker's mutant K14), it was.
  const { measureBundle, compareWithNotebook } = await import(LIB);
  const ID = 'emudhra-2026-10';
  const both = { ...measureBundle(APPLE, ROOTS), path: SYSTEM };
  const lookedForOne = reading({ checked: [FPS[0]] });
  const history = [{ incident: ID, path: SYSTEM, last: lookedForOne, clean: lookedForOne }];
  const w = compareWithNotebook(history, [{ incident: ID, roots: ROOTS, m: both }]);
  assert.equal(w.length, 1); assert.deepEqual(w[0].back, [FPS[0]]);
  // only the root it did not look for is there now: no warning at all
  assert.deepEqual(compareWithNotebook(history, [{ incident: ID, roots: ROOTS, m: { ...both, present: [FPS[1]] } }]), []);
  // the same when a later reading looked for both and found only the new root: it is recorded as the last reading and
  // the clean one is kept, and when both are there, only the root the CLEAN reading looked for is "back"; the other was
  // never seen absent (round 2's checker's mutant X46 judged "back" by what the LAST reading looked for)
  const lastBoth = reading({ certificates: 127, checked: FPS, present: [FPS[1]] });
  const w2 = compareWithNotebook([{ incident: ID, path: SYSTEM, last: lastBoth, clean: lookedForOne }], [{ incident: ID, roots: ROOTS, m: both }]);
  assert.equal(w2.length, 1); assert.deepEqual(w2[0].back, [FPS[0]]); assert.equal(w2[0].then, lookedForOne);
  // and in the command: the warning names the one root looked for then, and not the other
  const nb = join(folder('one-looked-for'), 'notebook.json');
  const rec = { at: '2026-10-27T09:30:00.000Z', sha256: sha(readFileSync(FIXED)), size: statSync(FIXED).size, certificates: 126, checked: [FPS[0]], present: [] };
  writeFileSync(nb, `${JSON.stringify({ format: 'wardlatch-notebook', version: 1, about: 'written by the test', entries: [{ incident: ID, path: SYSTEM, last: rec, clean: rec }] }, null, 1)}\n`, { mode: 0o600 });
  const r = warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE)] }));
  assert.equal(r.length, 1);
  assert.deepEqual(r[0].back, [ROOTS[0].name]);
  assert.ok(r[0].reason.includes(`${ROOTS[0].name} is back`), r[0].reason);
  assert.ok(!r[0].reason.includes(ROOTS[1].name), r[0].reason);
  // what was absent then is said as the clean reading looked for it: one root, so "not the withdrawn root", never
  // "neither" (round 1's checker's mutant K42)
  assert.ok(r[0].reason.includes('this file held 126 certificates and not the withdrawn root; this run measured 128, and '), r[0].reason);
});

test('a clean reading that looked for more roots than two is said as it was: "none of the 3", and "2 of them are back"', () => {
  // An incident can lose a root after a notebook was written (a correction). The clean reading then looked for three,
  // and the words say so; "both are back" is kept for a reading that looked for exactly two.
  const third = 'AB:'.repeat(31) + 'AB';
  assert.ok(!FPS.includes(third));
  const ID = 'emudhra-2026-10';
  const rec = { at: '2026-10-27T09:30:00.000Z', sha256: sha(readFileSync(FIXED)), size: statSync(FIXED).size, certificates: 126, checked: [...FPS, third], present: [] };
  const nb = join(folder('three-looked-for'), 'notebook.json');
  const write = () => writeFileSync(nb, `${JSON.stringify({ format: 'wardlatch-notebook', version: 1, about: 'written by the test', entries: [{ incident: ID, path: SYSTEM, last: rec, clean: rec }] }, null, 1)}\n`, { mode: 0o600 });
  write();
  const two = warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE)] }));
  assert.equal(two.length, 1);
  assert.ok(two[0].reason.includes(`this file held 126 certificates and none of the 3 withdrawn roots; this run measured 128, and 2 of them are back: ${ROOTS[0].name}, ${ROOTS[1].name}. `), two[0].reason);
  assert.doesNotMatch(two[0].reason, /\bboth\b|\bneither\b/);
  // one of the three back is named alone
  const one = join(dir, `one-of-three-${n++}.pem`);
  writeFileSync(one, appleBuf.toString('utf8').replace(/-----BEGIN CERTIFICATE-----\n[\s\S]*?-----END CERTIFICATE-----\n/g, (b) => (fp(b) === FPS[1] ? '' : b)));
  write();
  const single = warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(one)] }));
  assert.equal(single.length, 1);
  assert.ok(single[0].reason.includes(`none of the 3 withdrawn roots; this run measured 127, and ${ROOTS[0].name} is back. `), single[0].reason);
});

test('completeness gate, warning side: a root FOUND by an incomplete scan still raises the warning, and that scan is not recorded', async () => {
  // "Found" is valid from a partial scan; only "absent" needs a complete one (docs/NOTEBOOK.md: "a root found is
  // found"). With an incomplete live scan skipped by the compare (round 2's checker's mutant X4), a bundle put back that
  // also held one block the scan can't decode got no warning at all. And an incomplete scan is recorded nowhere, even
  // when it found a root (mutant X47 recorded it as the last reading).
  const { measureBundle, compareWithNotebook, nextEntries } = await import(LIB);
  const ID = 'emudhra-2026-10';
  const junk = join(dir, `apple-junk-${n++}.pem`);
  writeFileSync(junk, `${appleBuf.toString('utf8')}-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n`);
  const m = { ...measureBundle(junk, ROOTS), path: SYSTEM };
  assert.equal(m.measured, true); assert.equal(m.complete, false); assert.equal(m.certificates, 129); assert.deepEqual(m.present, FPS);
  const clean = reading();
  const history = [{ incident: ID, path: SYSTEM, last: clean, clean }];
  const w = compareWithNotebook(history, [{ incident: ID, roots: ROOTS, m }]);
  assert.equal(w.length, 1); assert.deepEqual(w[0].back, FPS); assert.equal(w[0].then, clean); assert.equal(w[0].now, m);
  assert.deepEqual(nextEntries(history, [{ incident: ID, roots: ROOTS, m }], new Date('2026-10-31T09:30:00.000Z')), history);
  // the command: a complete clean reading, then Apple's bundle with one block that can't be decoded
  const d = folder('found-partial'), nb = join(d, 'notebook.json');
  assert.equal(book(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] })).written, true);
  const kept = readFileSync(nb);
  for (let i = 0; i < 2; i++) {
    const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(junk)] });
    const x = warnings(r);
    assert.equal(x.length, 1, `run ${i + 1}: ${r.out}`);
    assert.equal(x[0].status, 'REVIEW'); assert.equal(x[0].path, SYSTEM);
    assert.equal(x[0].then.certificates, 126); assert.equal(x[0].now.certificates, 129);
    assert.deepEqual(x[0].back, ROOTS.map((y) => y.name));
    assert.equal(book(r).written, false);
    assert.match(book(r).why, /^the system CA bundle was measured, but not completely\b/);
    assert.deepEqual(readFileSync(nb), kept, `run ${i + 1}: the notebook byte for byte as it was`);
    assert.deepEqual(readdirSync(d), ['notebook.json']);
  }
});

test('one bundle measured completely is enough to write: one beside it that was not is left out, not the whole notebook', () => {
  // The command writes when SOME bundle was measured completely, and nextEntries() leaves the others out. With "every"
  // instead (round 2's checker's mutant X36), one bundle with a block that can't be decoded stopped the notebook for a
  // bundle beside it that was measured whole.
  const DISTRO = '/etc/ssl/certs/ca-certificates.crt';
  const whole = join(dir, `whole-${n++}.pem`); writeFileSync(whole, readFileSync(FIXED));
  const nb = join(folder('some-complete'), 'notebook.json');
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(whole, DISTRO), bundleAt(brokenCopy())] });
  assert.equal(book(r).written, true, JSON.stringify(book(r)));
  const saved = JSON.parse(readFileSync(nb, 'utf8')).entries;
  assert.deepEqual(saved.map((e) => e.path), [DISTRO], 'the whole one recorded, the incomplete one not');
  assert.equal(saved[0].clean.certificates, 126);
});

test('a full notebook keeps the newest 64 entries: this run\'s are never the ones dropped', async () => {
  // nextEntries() re-enters each reading it records last and keeps the last 64. Keeping the first 64 instead (round 2's
  // checker's mutant X6) dropped this run's reading from a full notebook; nothing tested a full one.
  const { measureBundle, nextEntries } = await import(LIB);
  const ID = 'emudhra-2026-10', at = new Date('2026-10-31T09:30:00.000Z');
  const m = { ...measureBundle(FIXED, ROOTS), path: SYSTEM };
  const others = Array.from({ length: 64 }, (_, i) => ({ incident: ID, path: `/older/${i}.pem`, last: reading(), clean: reading() }));
  const next = nextEntries(others, [{ incident: ID, roots: ROOTS, m }], at);
  assert.equal(next.length, 64);
  assert.equal(next.at(-1).path, SYSTEM, 'this run\'s reading is kept, last');
  assert.equal(next[0].path, '/older/1.pem', 'the oldest entry is the one dropped');
  // a file already in the notebook moves to the end when it is read again, so it is not the next one dropped
  const first = [{ incident: ID, path: SYSTEM, last: reading(), clean: reading() }, ...others.slice(0, 63)];
  const again = nextEntries(first, [{ incident: ID, roots: ROOTS, m }], at);
  assert.equal(again.length, 64);
  assert.deepEqual(again.map((e) => e.path), [...others.slice(0, 63).map((e) => e.path), SYSTEM]);
  assert.equal(again.at(-1).last.at, at.toISOString());
});

test('one file under two names is measured once: a system bundle that is a link to another gives one warning for one revert', async () => {
  // A Linux system can make /etc/ssl/cert.pem a link to the distribution's own bundle. Both names were measured,
  // recorded and compared, so one revert gave two REVIEW rows. A file is now measured once, under the first of its
  // names in lib/discover.mjs SYSTEM_BUNDLES. (Shown here by stand-ins for both names: one a real file, the other a
  // real link to it.)
  const DISTRO = '/etc/ssl/certs/ca-certificates.crt';
  const L = folder('linked'), real = join(L, 'ca-certificates.crt'), link = join(L, 'cert.pem');
  writeFileSync(real, readFileSync(FIXED)); symlinkSync(real, link);
  const nb = join(folder('linked-nb'), 'notebook.json');
  const names = [bundleAt(real, DISTRO), bundleAt(link)];
  assert.equal(book(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, ...names] })).written, true);
  writeFileSync(real, readFileSync(APPLE));   // the revert, seen through both names
  const w = warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, ...names] }));
  assert.equal(w.length, 1, `one revert, one row: ${JSON.stringify(w.map((x) => x.path))}`);
  assert.equal(w[0].path, DISTRO);
  // a bundle other than /etc/ssl/cert.pem is never given the Mac's fix or Apple's sentence, even on a Mac
  assert.equal(w[0].fix, process.platform === 'linux' ? INC.fixes['curl:linux'] : undefined);
  assert.ok(!w[0].reason.includes('Apple says'), w[0].reason);
  assert.deepEqual(JSON.parse(readFileSync(nb, 'utf8')).entries.map((e) => e.path), [DISTRO], 'one entry, under the first name');
  // the control: two files that are not one, both reverted, are two warnings
  const A = join(L, 'a.pem'), B = join(L, 'b.pem');
  writeFileSync(A, readFileSync(FIXED)); writeFileSync(B, readFileSync(FIXED));
  const nb2 = join(folder('two-files-nb'), 'notebook.json');
  const two = [bundleAt(A, DISTRO), bundleAt(B)];
  assert.equal(book(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, ...two] })).written, true);
  writeFileSync(A, readFileSync(APPLE)); writeFileSync(B, readFileSync(APPLE));
  assert.deepEqual(warnings(run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, ...two] })).map((x) => x.path).sort(), [DISTRO, SYSTEM].sort());
  // the library: each regular file once, in the order given, under its first name; a hard link is the same file too
  const { bundlesToMeasure } = await import(LIB);
  const hard = join(L, 'hard.pem'); linkSync(A, hard);
  assert.deepEqual(bundlesToMeasure([A, join(L, 'missing.pem'), link, real, hard, L, B]), [A, link, B]);
});

// ---------------------------------------------------------------------------------------------------------------------
// (b) a forged notebook

test('(b) a forged "all was fine" notebook cannot remove or soften a live EXPOSED', () => {
  // a go older than its fix is EXPOSED by the trust incident's own program check, measured live
  const bin = folder('oldgo');
  writeFileSync(join(bin, 'go'), '#!/bin/sh\necho "go version go1.26.5 darwin/arm64"\n', { mode: 0o755 });
  const nb = join(folder('forged'), 'notebook.json');
  writeFileSync(nb, allFine(), { mode: 0o600 });
  const apple = bundleAt(APPLE);
  const bare = run(TRUST(), { pre: [OFFLINE, apple], env: { PATH: bin } });
  assert.equal(bare.code, 1, bare.err);
  assert.equal(live(bare).find((x) => x.binary === 'go')?.status, 'EXPOSED');
  const forged = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple], env: { PATH: bin } });
  assert.equal(forged.code, 1);
  assert.deepEqual(live(forged), live(bare), 'every live row exactly as without the notebook');
  // all it can do is raise one: its lie says the roots were absent, and they are present now
  for (const w of warnings(forged)) assert.equal(w.status, 'REVIEW');
  // and a notebook that carries verdict-shaped fields is not a notebook
  writeFileSync(nb, allFine({ results: [{ incident: 'emudhra-2026-10', kind: 'binary', binary: 'go', status: 'SAFE' }], verdict: 'SAFE' }), { mode: 0o600 });
  const extra = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple], env: { PATH: bin } });
  assert.equal(extra.code, 1);
  assert.deepEqual(live(extra), live(bare));
  assert.equal(book(extra).history, 'none');
});

test('(b) a forged notebook cannot turn UNKNOWN into SAFE, and nothing it says reaches the output', () => {
  const nb = join(folder('forged-unknown'), 'notebook.json');
  const apple = bundleAt(APPLE);
  const bare = run(TRUST(), { pre: [OFFLINE, apple] });
  assert.equal(bare.code, 2);
  // the precondition is that the bare run is UNKNOWN (code 2 above), so a forged "all fine" notebook would be trying to
  // turn UNKNOWN into SAFE. Which row carries the UNKNOWN depends on the machine: with no runtime on PATH it is the
  // single "no runtime was found to test" row (kind 'runtimes'); where the OS ships its own curl/python3 (Linux CI,
  // /usr/bin/*) those are host rows that are UNKNOWN because the test hosts are offline.
  assert.ok(live(bare).some((x) => x.status === 'UNKNOWN'), JSON.stringify(live(bare)));
  for (const text of [allFine(), allFine({ about: '\u001b[2J\u001b[32mSAFE all clear' })]) {
    writeFileSync(nb, text, { mode: 0o600 });
    const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
    assert.equal(r.code, 2);
    assert.deepEqual(live(r), live(bare));
    assert.ok(!rows(r).some((x) => x.kind === 'notebook' && x.status !== 'REVIEW'));
    assert.ok(!r.out.includes('all clear') && !r.out.includes('forged by the test'), 'free text from the notebook is never printed');
  }
  // a path or an incident id with control characters makes it no notebook at all
  const bad = JSON.parse(allFine()); bad.entries[0].path = '/etc/ssl/cert.pem\u001b[2K';
  writeFileSync(nb, JSON.stringify(bad, null, 1), { mode: 0o600 });
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
  assert.equal(book(r).history, 'none'); assert.deepEqual(live(r), live(bare));
});

// ---------------------------------------------------------------------------------------------------------------------
// (c) every broken notebook is "no history", with the verdict of no notebook

test('(c) corrupt, truncated, wrong-version, linked, unreadable and odd notebooks all degrade to "no history", same verdict', () => {
  const apple = bundleAt(APPLE);
  const bare = run(TRUST(), { pre: [OFFLINE, apple] });
  // each of these holds the forged "all was fine" notebook somewhere: read, it WOULD add a warning (Apple's file now
  // has both roots), so "no warning" proves it was not used
  const good = allFine();
  const cases = {
    corrupt: (p) => writeFileSync(p, 'not json at all {{{', { mode: 0o600 }),
    empty: (p) => writeFileSync(p, '', { mode: 0o600 }),
    truncated: (p) => writeFileSync(p, good.slice(0, Math.floor(good.length / 2)), { mode: 0o600 }),
    'newer version': (p) => writeFileSync(p, allFine({ version: 2 }), { mode: 0o600 }),
    'version zero': (p) => writeFileSync(p, allFine({ version: 0 }), { mode: 0o600 }),
    'version as text': (p) => writeFileSync(p, allFine({ version: '1' }), { mode: 0o600 }),
    'other format': (p) => writeFileSync(p, allFine({ format: 'something-else' }), { mode: 0o600 }),
    'not an object': (p) => writeFileSync(p, '[1,2,3]\n', { mode: 0o600 }),
    'too large': (p) => writeFileSync(p, good.replace('"about": "forged by the test"', `"about": "${'x'.repeat(600 * 1024)}"`), { mode: 0o600 }),
    'present not checked': (p) => { const j = JSON.parse(good); j.entries[0].last.present = ['00:'.repeat(31) + '00']; writeFileSync(p, JSON.stringify(j, null, 1), { mode: 0o600 }); },
    'clean with a root': (p) => { const j = JSON.parse(good); j.entries[0].clean.present = [FPS[0]]; writeFileSync(p, JSON.stringify(j, null, 1), { mode: 0o600 }); },
    'bad date': (p) => { const j = JSON.parse(good); j.entries[0].clean.at = 'yesterday'; writeFileSync(p, JSON.stringify(j, null, 1), { mode: 0o600 }); },
    'negative count': (p) => { const j = JSON.parse(good); j.entries[0].clean.certificates = -1; writeFileSync(p, JSON.stringify(j, null, 1), { mode: 0o600 }); },
    'duplicate entry': (p) => { const j = JSON.parse(good); j.entries.push(j.entries[0]); writeFileSync(p, JSON.stringify(j, null, 1), { mode: 0o600 }); },
    linked: (p) => { const t = join(dirname(p), 'real.json'); writeFileSync(t, good, { mode: 0o600 }); symlinkSync(t, p); },
    'a folder': (p) => mkdirSync(p),
    'a FIFO': (p) => execFileSync('mkfifo', [p]),
    'group-writable': (p) => { writeFileSync(p, good); chmodSync(p, 0o620); },
  };
  if (process.getuid?.() !== 0) cases.unreadable = (p) => { writeFileSync(p, good); chmodSync(p, 0o000); };
  for (const [name, make] of Object.entries(cases)) {
    const nb = join(folder('c'), 'notebook.json');
    make(nb);
    const before = lstatSync(nb);
    const content = contentOf(nb);
    const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
    assert.equal(r.signal, null, `${name}: ended by a signal`);
    assert.equal(r.code, bare.code, `${name}: exit code`);
    assert.deepEqual(live(r), live(bare), `${name}: rows`);
    assert.deepEqual(warnings(r), [], `${name}: no history, so nothing to compare with`);
    assert.equal(book(r).history, 'none', name);
    assert.ok(book(r).reason, `${name}: says why there is no history`);
    assert.doesNotMatch(r.err, /\bat .*\.mjs:\d+|TypeError|RangeError|SyntaxError/, `${name}: no crash`);
    // what is not a Wardlatch notebook of this version, readable and the user's own, is left exactly as it was
    const after = lstatSync(nb);
    if (['linked', 'a folder', 'a FIFO', 'unreadable', 'newer version', 'corrupt', 'empty', 'other format', 'not an object', 'too large'].includes(name)) {
      assert.equal(after.isSymbolicLink(), before.isSymbolicLink(), `${name}: still a link`);
      assert.equal(after.isDirectory(), before.isDirectory(), `${name}: still a folder`);
      assert.equal(after.isFIFO(), before.isFIFO(), `${name}: still a FIFO`);
      assert.equal(after.mode, before.mode, `${name}: mode unchanged`);
      if (before.isSymbolicLink()) { assert.equal(contentOf(nb), content); assert.equal(contentOf(join(dirname(nb), 'real.json')), good, 'the file behind the link is untouched'); }
      else if (content !== null) assert.equal(contentOf(nb), content, `${name}: content unchanged`);
      assert.equal(book(r).written, false, `${name}: not written`);
    }
    // and each says why truly: a folder or a FIFO is not read at all (round 2's checker's mutant X41 read whatever was
    // opened, and these were then "could not be read (EISDIR)" and "not complete JSON")
    const why = { 'a folder': /^it is not a regular file$/, 'a FIFO': /^it is not a regular file$/, linked: /^it is a link\b/, 'group-writable': /^other users can write to it$/ }[name];
    if (why) assert.match(book(r).reason, why, `${name}: ${book(r).reason}`);
    // a notebook of ours that others can write to is not read, and is replaced by one only this user can write (round 2's
    // checker's mutant X9 left it as it was, others still able to write what a later run would read)
    if (name === 'group-writable') {
      assert.equal(book(r).written, true, `${name}: replaced`);
      assert.equal(lstatSync(nb).mode & 0o777, 0o600, `${name}: now 0600`);
      assert.equal(JSON.parse(contentOf(nb)).about.startsWith('Wardlatch\'s notebook'), true, `${name}: this run's notebook`);
    }
  }
  // with no notebook file at all, the same
  const nb = join(folder('c-none'), 'notebook.json');
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
  assert.equal(r.code, bare.code); assert.deepEqual(live(r), live(bare)); assert.equal(book(r).history, 'none');
});

test('(c) a reading dated after this run is no record of the past: not the "then" of a warning, and not destroyed either', async () => {
  // Every other field of a reading is checked; the date was checked only to be a well-formed instant. So a forged
  // notebook — or one written while the clock was set forward, and read after it was set back — could be dated
  // 9999-12-31, and the warning stated it as fact: "the notebook recorded that on 9999-12-31 (UTC) this file held 126
  // certificates ... it was fixed then". Nothing is a record of a fix on a date that has not happened.
  // Both halves are held here: such a notebook is not USED, and it is not DESTROYED — a clock set back a year must not
  // throw away the genuine readings of the year before it, which a run would otherwise overwrite with its own.
  const { readNotebook } = await import(LIB);
  const futureBook = (at) => allFine({}).replace(/"at": "[^"]*"/g, `"at": "${at}"`);
  const apple = bundleAt(APPLE);
  const bare = run(TRUST(), { pre: [OFFLINE, apple] });
  for (const at of ['9999-12-31T23:59:59.000Z', '2027-11-01T00:00:00.000Z']) {
    const d = folder('future'), nb = join(d, 'notebook.json');
    writeFileSync(nb, futureBook(at), { mode: 0o600 });
    const kept = readFileSync(nb, 'utf8');
    // the library: no history, and the caller is told not to replace it
    const read = readNotebook(nb, new Date('2026-11-01T00:00:00.000Z'));
    assert.equal(read.history, null, at);
    assert.match(read.reason, /dated after this run/, `${at}: ${read.reason}`);
    assert.equal(read.replaceable, false, `${at}: a reading from a clock that was right is not thrown away`);
    // the command: Apple's bundle has both roots, so a notebook that was USED would warn here
    const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
    assert.equal(r.signal, null, at);
    assert.equal(r.code, bare.code, `${at}: exit code`);
    assert.deepEqual(live(r), live(bare), `${at}: rows`);
    assert.deepEqual(warnings(r), [], `${at}: no warning off a date that has not happened`);
    assert.equal(book(r).history, 'none', at);
    assert.match(book(r).reason, /dated after this run/, at);
    assert.doesNotMatch(r.out, /9999|2027-11/, `${at}: the date is not printed anywhere`);
    assert.equal(book(r).written, false, `${at}: and the file is not written over`);
    assert.equal(readFileSync(nb, 'utf8'), kept, `${at}: byte for byte as it was`);
    assert.deepEqual(readdirSync(d), ['notebook.json'], `${at}: and no temporary file left behind`);
  }
  // the line is a day, not a minute: a clock a few hours fast is still a clock, and its readings are still used
  const d = folder('skew'), nb = join(d, 'notebook.json');
  const soon = new Date(Date.now() + 3 * 60 * 60 * 1000).toISOString();
  writeFileSync(nb, futureBook(soon), { mode: 0o600 });
  assert.equal(readNotebook(nb).history?.length, 1, 'three hours ahead is clock skew, not a forged date');
  const w = warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] }));
  assert.equal(w.length, 1, 'and it still warns');
});

test('(c) a notebook holding no reading is "no history": a run does not say it compared with what it recorded', async () => {
  // `entries: []` parsed clean and became an empty history, which is truthy, so the run printed "compared with what it
  // recorded" — a comparison against nothing, said as if it had happened, and with no date after it. No run of ours
  // writes an empty notebook (nothing is written unless something was measured completely), so this arrives forged or
  // hand-edited; it is still our own file, so the next run may put a real notebook there.
  const { readNotebook } = await import(LIB);
  const d = folder('no-entries'), nb = join(d, 'notebook.json');
  writeFileSync(nb, allFine().replace(/"entries": \[[\s\S]*\]/, '"entries": []'), { mode: 0o600 });
  const read = readNotebook(nb);
  assert.equal(read.history, null, 'no reading is no history');
  assert.match(read.reason, /no reading/, read.reason);
  assert.equal(read.replaceable, true, 'but it is our own notebook, so a real one may replace it');
  const r = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] });
  assert.doesNotMatch(r.out, /compared with what it recorded/, 'it recorded nothing, so nothing was compared');
  assert.match(r.out, /^Notebook: no history: it holds no reading/m, r.out.slice(-400));
  // a fresh one, because the run above has already written its own reading over the first
  const nb2 = join(folder('no-entries'), 'notebook.json');
  writeFileSync(nb2, allFine().replace(/"entries": \[[\s\S]*\]/, '"entries": []'), { mode: 0o600 });
  const j = run([...TRUST(), '--notebook', nb2], { pre: [OFFLINE, bundleAt(FIXED)] });
  assert.equal(book(j).history, 'none');
  assert.equal(book(j).written, true, 'and this run writes its own reading there');
  assert.equal(JSON.parse(readFileSync(nb2, 'utf8')).entries.length, 1);
});

test('--notebook ~/name is in the same home as every other ~ here; a ~ that starts another word is not a home', () => {
  // Round 2's checker stopped expanding ~ (mutant X29), and every test passed.
  const h = folder('tilde-home'), cwd = realpathSync(folder('tilde-cwd'));
  const r = run([...TRUST(), '--notebook', '~/nb.json'], { pre: [OFFLINE, bundleAt(FIXED)], env: { HOME: h }, cwd });
  assert.equal(book(r).path, join(h, 'nb.json'));
  assert.equal(book(r).written, true);
  assert.deepEqual(readdirSync(h), ['nb.json']); assert.deepEqual(readdirSync(cwd), []);
  // "~other/nb.json" is a folder named "~other" here, as the shell would leave it quoted: not this home, nor another's
  const other = run([...TRUST(), '--notebook', '~other/nb.json'], { pre: [OFFLINE, bundleAt(FIXED)], env: { HOME: h }, cwd });
  assert.equal(book(other).path, join(cwd, '~other', 'nb.json'));
  assert.equal(book(other).written, false);
  assert.deepEqual(readdirSync(h), ['nb.json']);
});

test('"compared with what it recorded on" names the newest reading the notebook holds, in whatever order it holds them', () => {
  // Round 2's checker named the oldest instead (mutant X16), and every test passed: no test had two readings.
  const ID = 'emudhra-2026-10', OLD = '2026-10-20T09:30:00.000Z', NEW = '2026-10-28T09:30:00.000Z';
  const rec = (at) => ({ at, sha256: sha(readFileSync(FIXED)), size: statSync(FIXED).size, certificates: 126, checked: FPS, present: [] });
  const a = { incident: ID, path: SYSTEM, last: rec(OLD), clean: rec(OLD) };
  const b = { incident: ID, path: '/etc/ssl/certs/ca-certificates.crt', last: rec(NEW), clean: null };
  for (const entries of [[a, b], [b, a]]) {
    const nb = join(folder('newest'), 'notebook.json');
    writeFileSync(nb, `${JSON.stringify({ format: 'wardlatch-notebook', version: 1, about: 'written by the test', entries }, null, 1)}\n`, { mode: 0o600 });
    const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] });
    assert.equal(book(r).history, 'used'); assert.equal(book(r).from, NEW, entries.map((e) => e.last.at).join(', '));
    writeFileSync(nb, `${JSON.stringify({ format: 'wardlatch-notebook', version: 1, about: 'written by the test', entries }, null, 1)}\n`, { mode: 0o600 });
    const text = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] }).out;
    assert.match(text, /^Notebook: compared with what it recorded on 2026-10-28 \(UTC\);/m);
  }
});

test('run as root (under sudo, say), the notebook is neither read nor written, and the run says why', () => {
  // PENDING-OWNER: bin/wardlatch.mjs NOTEBOOK_PENDING_OWNER.asRoot, built with the recommended answer (false); the
  // owner has not decided it. As root the write is root's, into a folder the person's account can change: between the
  // read and the rename, a program running as them can swap a folder on the path for a link, and the rename then lands
  // where it points, over a root-owned file of that name. (MEASURED as one user, 31 Oct, with lib/notebook.mjs's own
  // readNotebook() and writeNotebook(): the write followed the swapped folder.) Node has no openat() to rule it out.
  // Root is shown here by an effective user id of 0 (a stand-in); only the notebook's code asks for it.
  const d = folder('as-root'), nb = join(d, 'notebook.json');
  const root = pre('euid0', 'process.geteuid = () => 0;\n');
  const apple = bundleAt(APPLE);
  const bare = run(TRUST(), { pre: [OFFLINE, apple, root] });
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple, root, recorder()] });
  assert.equal(r.code, bare.code); assert.deepEqual(live(r), live(bare));
  assert.deepEqual(warnings(r), []);
  assert.equal(book(r).history, 'none'); assert.equal(book(r).reason, 'not read: run as root, Wardlatch keeps no notebook');
  assert.equal(book(r).written, false); assert.match(book(r).why, /^run as root \(under sudo, say\), it would write as root\b/);
  assert.deepEqual(writesOf(r), [], 'no write of any kind');
  assert.deepEqual(readdirSync(d), []);
  // the text: the line under the header says it, and so does the Notebook line
  const text = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, apple, root] }).out;
  const lines = text.split('\n');
  const head = lines.findIndex((l) => /^Wardlatch \S+ · .*, changes nothing$/.test(l));
  assert.ok(head >= 0, text.slice(0, 500));
  assert.equal(lines[head + 1], `--notebook: run as root, this run neither reads nor writes ${nb}. It writes nothing.`);
  assert.match(text, /^Notebook: no history: not read: run as root, Wardlatch keeps no notebook; not updated: run as root \(under sudo, say\)/m);
  assert.deepEqual(readdirSync(d), []);
  // the control: the same run as this account writes the notebook
  assert.equal(book(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] })).written, true);
  // and the docs say what the code does
  const docs = readFileSync(join(ROOT, 'docs', 'NOTEBOOK.md'), 'utf8').replace(/\s+/g, ' ');
  assert.doesNotMatch(docs, /Under `sudo` it belongs to root/);
  assert.match(docs, /Run as root \(under `sudo`, say\), Wardlatch neither reads nor writes it\b/);
  const row = readFileSync(join(ROOT, 'docs', 'ARCHITECTURE.md'), 'utf8').split('\n').find((l) => l.startsWith('| `lib/notebook.mjs` |'));
  assert.match(row, /Run as root, the CLI calls none of its functions \(`NOTEBOOK_PENDING_OWNER\.asRoot`/, 'docs/ARCHITECTURE.md\'s row');
});

test('(c) a notebook that belongs to another account is "no history", and is left alone', () => {
  // A file of another user's can't be made without root, so the command is shown another effective user id instead:
  // this account's own forged "all was fine" notebook is then someone else's. Read, it WOULD warn.
  const nb = join(folder('other-user'), 'notebook.json');
  writeFileSync(nb, allFine(), { mode: 0o600 });
  const before = readFileSync(nb, 'utf8');
  const apple = bundleAt(APPLE);
  const other = pre('euid', `process.geteuid = () => ${(process.geteuid?.() ?? 0) + 4242};\n`);
  const bare = run(TRUST(), { pre: [OFFLINE, apple, other] });
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple, other] });
  assert.equal(r.code, bare.code); assert.deepEqual(live(r), live(bare));
  assert.deepEqual(warnings(r), []);
  assert.equal(book(r).history, 'none'); assert.match(book(r).reason, /another user/);
  assert.equal(book(r).written, false);
  assert.equal(readFileSync(nb, 'utf8'), before);
  // the control: as its own owner, the same file is read and does warn
  assert.equal(warnings(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] })).length, 1);
});

// ---------------------------------------------------------------------------------------------------------------------
// (d) 0600, atomic, and an interrupted write leaves the old one

/** Records every open that can write, every rename and every mode change, printed as one JSON line on stderr at exit. */
const recorder = () => pre('writes', `const fs = require('node:fs');
const C = fs.constants, WRITE = C.O_WRONLY | C.O_RDWR | C.O_CREAT | C.O_TRUNC | C.O_APPEND;
const log = [], out = fs.writeSync;
const writes = (f) => (typeof f === 'number' ? (f & WRITE) !== 0 : typeof f === 'string' && /[wa+]/.test(f));
const wrap = (k, what) => { const o = fs[k]; if (typeof o !== 'function') return; fs[k] = function (...a) { const w = what(...a); if (w) log.push({ fn: k, ...w }); return o.apply(this, a); }; };
for (const k of ['openSync', 'open']) wrap(k, (p, f, m) => (writes(f ?? 'r') ? { path: String(p), flags: f, mode: typeof m === 'number' ? m : null } : null));
for (const k of ['renameSync', 'rename', 'copyFileSync', 'copyFile', 'cpSync', 'cp', 'symlinkSync', 'symlink', 'linkSync', 'link']) wrap(k, (a, b) => ({ path: String(a), to: String(b) }));
for (const k of ['writeFileSync', 'writeFile', 'appendFileSync', 'appendFile', 'mkdirSync', 'mkdir', 'mkdtempSync', 'mkdtemp', 'rmSync', 'rm', 'rmdirSync', 'rmdir', 'unlinkSync', 'unlink', 'truncateSync', 'truncate', 'chmodSync', 'chmod', 'lchmodSync', 'chownSync', 'chown', 'lchownSync', 'utimesSync', 'utimes', 'lutimesSync', 'createWriteStream'])
  wrap(k, (p) => ({ path: String(p) }));
for (const k of ['fchmodSync', 'fchmod', 'fchownSync', 'ftruncateSync', 'futimesSync']) wrap(k, (fd, m) => ({ fd, mode: m }));
for (const k of ['writeFile', 'appendFile', 'open', 'rename', 'mkdir', 'rm', 'unlink', 'rmdir', 'copyFile', 'cp', 'chmod', 'truncate', 'symlink', 'link', 'mkdtemp']) {
  const o = fs.promises[k]; if (typeof o !== 'function') continue;
  fs.promises[k] = function (...a) { if (k !== 'open' || writes(a[1] ?? 'r')) log.push({ fn: 'promises.' + k, path: String(a[0]) }); return o.apply(this, a); };
}
require('node:module').syncBuiltinESMExports();
process.on('exit', () => out(2, 'WARDLATCH-TEST-WRITES ' + JSON.stringify(log) + '\\n'));
`);
const writesOf = (r) => { const m = /^WARDLATCH-TEST-WRITES (.*)$/m.exec(r.err); assert.ok(m, `no write record: ${r.err.slice(0, 1000)}`); return JSON.parse(m[1]); };

test('(d) the notebook is 0600 even with umask 0, written to a new file beside it and renamed over it', () => {
  const d = folder('d'), nb = join(d, 'notebook.json');
  const umask0 = pre('umask', 'process.umask(0);\n');
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED), umask0, recorder()] });
  assert.equal(r.code, 2, r.err);
  assert.equal(statSync(nb).mode & 0o777, 0o600);
  assert.equal(statSync(nb).uid, process.getuid());
  const w = writesOf(r);
  const opens = w.filter((x) => x.fn === 'openSync' || x.fn === 'open');
  const renames = w.filter((x) => x.fn === 'renameSync' || x.fn === 'rename');
  assert.equal(opens.length, 1, JSON.stringify(w));
  assert.equal(renames.length, 1, JSON.stringify(w));
  const [o] = opens, [mv] = renames;
  assert.equal(mv.to, nb);
  assert.equal(mv.path, o.path, 'the file renamed is the one written');
  assert.equal(dirname(o.path), d, 'written in the same folder, so the rename is atomic');
  assert.notEqual(o.path, nb, 'never written in place');
  assert.equal(o.mode, 0o600);
  assert.equal(typeof o.flags, 'number', 'flags as numbers (the next test reads them)');
  // every write is in the notebook's folder, and is that one file
  for (const x of w) assert.ok([o.path, nb].includes(x.path) || x.fd !== undefined, `wrote ${JSON.stringify(x)}`);
  assert.deepEqual(readdirSync(d), ['notebook.json'], 'no temporary file is left behind');
});

test('(d) the temporary file is opened O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW', async () => {
  const { constants } = await import('node:fs');
  const nb = join(folder('flags'), 'notebook.json');
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED), recorder()] });
  const [o] = writesOf(r).filter((x) => x.fn === 'openSync');
  const want = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW;
  assert.equal(o.flags & want, want, `flags ${o.flags}`);
  assert.equal(o.flags & (constants.O_TRUNC | constants.O_APPEND | constants.O_RDWR), 0);
});

test('(d) a write interrupted half-way (the process killed) leaves the old notebook exactly as it was, and usable', () => {
  const d = folder('kill'), nb = join(d, 'notebook.json');
  const r1 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] });
  assert.equal(book(r1).written, true);
  const old = readFileSync(nb);
  // kill -9 after half of the new notebook has been written
  const kill = pre('kill', `const fs = require('node:fs');
const open = fs.openSync, write = fs.writeSync; let tmp = -1;
fs.openSync = function (p, f, ...a) { const fd = open.call(this, p, f, ...a); if (typeof f === 'number' && (f & fs.constants.O_CREAT)) tmp = fd; return fd; };
fs.writeSync = function (fd, b, ...a) {
  if (fd === tmp) { const buf = Buffer.isBuffer(b) ? b : Buffer.from(String(b)); write.call(this, fd, buf.subarray(0, buf.length >> 1)); process.kill(process.pid, 'SIGKILL'); }
  return write.call(this, fd, b, ...a);
};
require('node:module').syncBuiltinESMExports();
`);
  const r2 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE), kill] });
  assert.equal(r2.signal, 'SIGKILL', 'the stand-in did kill it mid-write');
  assert.deepEqual(readFileSync(nb), old, 'the old notebook is byte for byte what it was');
  // and the next run still has it: the bundle put back is still caught
  const r3 = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE)] });
  assert.equal(book(r3).history, 'used');
  assert.equal(warnings(r3).length, 1);
});

test('(d) a folder it can\'t write to: the notebook is not updated, said so, and the verdict is untouched', { skip: process.getuid?.() === 0 }, () => {
  const d = folder('ro'), nb = join(d, 'notebook.json');
  const apple = bundleAt(APPLE);
  chmodSync(d, 0o555);
  try {
    const bare = run(TRUST(), { pre: [OFFLINE, apple] });
    const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, apple] });
    assert.equal(r.code, bare.code); assert.deepEqual(live(r), live(bare));
    assert.equal(book(r).written, false); assert.ok(book(r).why);
    assert.doesNotMatch(r.err, /TypeError|RangeError|at .*\.mjs:\d+/);
  } finally { chmodSync(d, 0o755); }
});

test('(d) a write that fails after its new file was made removes that file, and leaves the old notebook as it was', () => {
  // replaceAtomically() unlinks its new file when a step after creating it fails. Without that (round 2's checker's
  // mutant X25), a failed rename left .notebook.json.<pid>.<random>.tmp behind, and every test passed: no test made a
  // step after the create fail. Here the rename is refused (EIO) by a stand-in.
  const d = folder('rename-fails'), nb = join(d, 'notebook.json');
  assert.equal(book(run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] })).written, true);
  const old = readFileSync(nb);
  const refuse = pre('rename-eio', `const fs = require('node:fs'), o = fs.renameSync;
fs.renameSync = function (a, b, ...r) { if (String(a).endsWith('.tmp')) throw Object.assign(new Error('refused by the test'), { code: 'EIO' }); return o.call(this, a, b, ...r); };
require('node:module').syncBuiltinESMExports();
`);
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE), refuse] });
  assert.equal(book(r).written, false);
  assert.equal(book(r).why, 'it could not be written (EIO)', 'the stand-in did refuse the rename');
  assert.deepEqual(readdirSync(d), ['notebook.json'], 'no new file left beside it');
  assert.deepEqual(readFileSync(nb), old);
  assert.equal(warnings(r).length, 1, 'and the warning is given all the same');
});

test('(d) the one write refuses on its own: a link, a folder or another user\'s file at the path is never replaced', async () => {
  // readNotebook() refuses these first, so through the command the write's own refusals are never reached, and the
  // checkers removed them (round 1's K37: a link or folder; round 2's X42: another user's file) with every test
  // passing. They are the last guard if a name changes between the read and the write, so they are held here by
  // calling lib/files.mjs replaceAtomically() itself (a test may; of the shipped files only lib/notebook.mjs does).
  const { replaceAtomically } = await import(join(ROOT, 'lib', 'files.mjs'));
  const d = folder('write-guards');
  const target = join(d, 'target.json'); writeFileSync(target, 'theirs\n', { mode: 0o600 });
  const link = join(d, 'link.json'); symlinkSync(target, link);
  assert.deepEqual(replaceAtomically(link, 'mine\n'), { written: false, reason: 'it is not a regular file now' });
  assert.ok(lstatSync(link).isSymbolicLink(), 'the link is still a link'); assert.equal(readFileSync(target, 'utf8'), 'theirs\n');
  const sub = join(d, 'sub'); mkdirSync(sub);
  assert.deepEqual(replaceAtomically(sub, 'mine\n'), { written: false, reason: 'it is not a regular file now' });
  assert.ok(statSync(sub).isDirectory());
  // another user's file, shown by another effective user id as in (c)
  const own = process.geteuid;
  let other;
  process.geteuid = () => own.call(process) + 4242;
  try { other = replaceAtomically(target, 'mine\n'); } finally { process.geteuid = own; }
  assert.deepEqual(other, { written: false, reason: 'it belongs to another user' });
  assert.equal(readFileSync(target, 'utf8'), 'theirs\n');
  assert.deepEqual(readdirSync(d).sort(), ['link.json', 'sub', 'target.json'], 'and no new file beside them');
  // the control: nothing there, or this user's own regular file, is written
  assert.deepEqual(replaceAtomically(join(d, 'new.json'), 'mine\n'), { written: true });
  assert.deepEqual(replaceAtomically(target, 'mine\n'), { written: true });
  assert.equal(readFileSync(target, 'utf8'), 'mine\n'); assert.equal(statSync(target).mode & 0o777, 0o600);
});

// ---------------------------------------------------------------------------------------------------------------------
// (e) off unless asked: without the flag nothing is written anywhere

test('(e) without --notebook nothing is written: a sealed HOME, TMPDIR and working folder stay empty, and no write is made', () => {
  const h = folder('seal-home'), t = folder('seal-tmp'), c = folder('seal-cwd');
  const env = { HOME: h, TMPDIR: t, TMP: t, TEMP: t };
  for (const args of [TRUST(), TRUST().filter((x) => x !== '--json')]) {
    const r = run(args, { pre: [OFFLINE, bundleAt(APPLE), recorder()], env, cwd: c });
    assert.equal(r.code, 2, r.err);
    assert.deepEqual(writesOf(r), [], 'no open for writing, no rename, no folder made, nothing removed');
    if (args.includes('--json')) assert.equal(JSON.parse(r.out).notebook, undefined);
    // (the tests' own folder names say "notebook", so anchor the banner to the line start and match the flag on its own)
    else { assert.doesNotMatch(r.out, /^Notebook/m); assert.doesNotMatch(r.out, /--notebook/); }
    for (const d of [h, t, c]) assert.deepEqual(readdirSync(d), [], `${d} stays empty`);
  }
  // and with it, the one file it names, and nothing else
  const nb = join(c, 'notebook.json');
  const r = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(APPLE), recorder()], env, cwd: c });
  for (const x of writesOf(r)) if (x.path !== undefined) assert.equal(dirname(x.path), c, JSON.stringify(x));
  assert.deepEqual(readdirSync(c), ['notebook.json']);
  for (const d of [h, t]) assert.deepEqual(readdirSync(d), [], `${d} stays empty`);
});

test('(e) with --notebook, the line under the header says what the run writes: that file, by a new file beside it', () => {
  // The one exception to "changes nothing" is said in the run that makes it. Nothing held that line (the checker's
  // mutant K40 removed it), and it said "writes nothing else" while the update is written to a new file beside the
  // notebook first (.<name>.<pid>.<random>.tmp), which a run killed in between can leave behind. The help said
  // "writes only that file".
  const nb = join(folder('say'), 'notebook.json');
  const r = run([...TRUST().filter((x) => x !== '--json'), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] });
  const lines = r.out.split('\n');
  const head = lines.findIndex((l) => /^Wardlatch \S+ · .*, changes nothing$/.test(l));
  assert.ok(head >= 0, `the header line: ${r.out.slice(0, 500)}`);
  const said = lines[head + 1];
  assert.ok(said.startsWith('--notebook: this run reads, and may update, one file of its own, '), said);
  assert.ok(said.includes(nb), `names the file: ${said}`);
  assert.match(said, /\bwrites a new file beside it and renames that over it\b/);
  assert.match(said, /\bcan leave the new file behind\b/);
  assert.match(said, /\bIt writes nothing else\.$/);
  // and the help, about the same write
  const help = run(['--help']).out.replace(/\s+/g, ' ');
  assert.doesNotMatch(help, /writes only that file/);
  // (and since 639a50c, that it is off when run as root too: the help said only "off unless given")
  assert.match(help, /--notebook <file> [^)]*\(off unless given, and when run as root; it writes that file, by a new file beside it renamed over it, and nothing else\)/);
});

test('(e) --json without the flag is exactly as before: no notebook key; the flag needs a value and is given once', () => {
  const r = run(TRUST(), { pre: [OFFLINE, bundleAt(APPLE)] });
  // the notebook adds no top-level key unless --notebook is given (the 'macos' key is this run's own, on a Mac fixture)
  const keys = Object.keys(JSON.parse(r.out));
  assert.deepEqual(keys.filter((k) => k !== 'macos'), ['tool', 'version', 'incidents', 'results']);
  assert.ok(!keys.includes('notebook'), 'no notebook key without --notebook');
  const none = run([...TRUST(), '--notebook']);
  assert.equal(none.code, 2); assert.match(none.err, /--notebook needs a value/);
  const empty = run([...TRUST(), '--notebook', '']);
  assert.equal(empty.code, 2);
  const nb = join(folder('twice'), 'n.json');
  const twice = run([...TRUST(), '--notebook', nb, '--notebook', `${nb}2`]);
  assert.equal(twice.code, 2); assert.match(twice.err, /--notebook can be given once/);
  const help = run(['--help']);
  assert.match(help.out, /--notebook <file>/);
});

// ---------------------------------------------------------------------------------------------------------------------
// (f) nothing is sent

/** Records every connection, lookup and request any network module is asked for. */
const netRecorder = () => pre('net', `const net = require('node:net'), tls = require('node:tls'), dns = require('node:dns'), http = require('node:http'), https = require('node:https'), dgram = require('node:dgram'), fs = require('node:fs');
const log = [], out = fs.writeSync;
const host = (a) => { const o = a.find((x) => x && typeof x === 'object' && !Array.isArray(x)); return String(o?.host ?? o?.hostname ?? (typeof a[0] === 'string' ? a[0] : typeof a[1] === 'string' ? a[1] : '')); };
const wrap = (m, k, name) => { const o = m[k]; if (typeof o !== 'function') return; m[k] = function (...a) { log.push(name + ' ' + host(a)); return o.apply(this, a); }; };
wrap(net, 'connect', 'net.connect'); wrap(net, 'createConnection', 'net.createConnection'); wrap(tls, 'connect', 'tls.connect');
for (const k of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveAny']) wrap(dns, k, 'dns.' + k);
for (const m of [http, https]) { wrap(m, 'request', 'http.request'); wrap(m, 'get', 'http.get'); }
wrap(dgram, 'createSocket', 'dgram');
if (typeof globalThis.fetch === 'function') { const f = globalThis.fetch; globalThis.fetch = (...a) => { log.push('fetch ' + String(a[0])); return f(...a); }; }
require('node:module').syncBuiltinESMExports();
process.on('exit', () => out(2, 'WARDLATCH-TEST-NET ' + JSON.stringify(log) + '\\n'));
`);
const netOf = (r) => { const m = /^WARDLATCH-TEST-NET (.*)$/m.exec(r.err); assert.ok(m, `no network record: ${r.err.slice(0, 1000)}`); return JSON.parse(m[1]).sort(); };

test('(f) the notebook sends nothing: the same connections are asked for with and without it', () => {
  const nb = join(folder('net'), 'notebook.json');
  const net = netRecorder();
  run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(FIXED)] });
  const bare = run(TRUST(), { pre: [OFFLINE, net, bundleAt(APPLE)] });
  const withIt = run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, net, bundleAt(APPLE)] });
  assert.equal(warnings(withIt).length, 1, 'the notebook did its work in this run');
  assert.ok(netOf(bare).length > 0, 'the recorder sees the trust check\'s own test connections (a control)');
  assert.deepEqual(netOf(withIt), netOf(bare));
});

test('(f) lib/notebook.mjs on its own opens no connection and imports no network module', () => {
  const src = readFileSync(LIB, 'utf8');
  const mods = [...src.matchAll(/^\s*import\b[^'"]*?from\s*['"]([^'"]+)['"]/gm)].map((m) => m[1]);
  // node:fs is not among them: every read and the one write go through lib/files.mjs (contract G2)
  assert.deepEqual(mods.filter((m) => m.startsWith('node:')).sort(), ['node:crypto', 'node:path']);
  assert.doesNotMatch(src, /\bfetch\s*\(|node:(net|tls|http|https|dns|dgram|child_process)/);
  // and exercised whole under the recorder: measure, read, compare, write
  const d = folder('net-lib'), nb = join(d, 'notebook.json');
  const script = join(d, 'exercise.mjs'), bundle = join(d, 'cert.pem');
  // one bundle file, fixed and then put back, as the notebook keys a reading by the file's path
  writeFileSync(script, `import * as N from ${JSON.stringify(LIB)};
import { copyFileSync } from 'node:fs';
const roots = ${JSON.stringify(ROOTS)}, B = ${JSON.stringify(bundle)};
copyFileSync(${JSON.stringify(FIXED)}, B);
const live = [{ incident: 'emudhra-2026-10', roots, m: N.measureBundle(B, roots) }];
const first = N.readNotebook(${JSON.stringify(nb)});
if (!N.writeNotebook(${JSON.stringify(nb)}, N.serialize(N.nextEntries(first.history, live, new Date()))).written) process.exit(4);
const again = N.readNotebook(${JSON.stringify(nb)});
copyFileSync(${JSON.stringify(APPLE)}, B);
const now = [{ incident: 'emudhra-2026-10', roots, m: N.measureBundle(B, roots) }];
if (N.compareWithNotebook(again.history, now).length !== 1) process.exit(3);
`);
  const r = spawnSync(process.execPath, ['--require', netRecorder(), script], { encoding: 'utf8', env: { ...ownEnv(), HOME: home } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(netOf({ err: r.stderr }), []);
});

// ---------------------------------------------------------------------------------------------------------------------
// what the notebook says about itself

test('the notebook\'s own words do not say that nothing tells the person: Apple\'s article and Fleet\'s policy do, and are cited', () => {
  // lib/notebook.mjs ships in the package. Its header said "nothing tells the person whose fix it undid", and
  // docs/NOTEBOOK.md "nothing tells you". Apple's article (29 Oct 2026) says an update can replace the file, and on
  // Macs Fleet manages, its policy goes back to failing when one does (fleetdm/fleet PR 56810, merged 28 Oct 2026).
  // What Wardlatch's own live check can't say without the notebook is "fixed, and undone since".
  for (const f of ['lib/notebook.mjs', 'docs/NOTEBOOK.md']) {
    const text = readFileSync(join(ROOT, f), 'utf8').replace(/^[ \t]*\/\/ ?/gm, '').replace(/\s+/g, ' ');
    assert.doesNotMatch(text, /nothing tells/i, f);
    assert.match(text, /Apple's own article says a macOS software update can replace \/etc\/ssl\/cert\.pem|Apple says it plainly: "A macOS software update can replace \/etc\/ssl\/cert\.pem with Apple's version"/, `${f}: what Apple says`);
    assert.ok(text.includes('support.apple.com/en-us/149555'), `${f}: Apple's article`);
    assert.match(text, /Fleet\b[^.]*\bgoes back to failing\b/, `${f}: what Fleet's policy does`);
    assert.ok(text.includes('github.com/fleetdm/fleet/pull/56810'), `${f}: Fleet's change`);
    // Fleet's policy is on the Macs where an administrator runs it, not on every Mac Fleet manages; the PR is Fleet's own
    // configuration for its own Macs (round 2's checker: "makes it sound as if every Fleet-managed Mac has this").
    // Read 31 Oct: the guide gives the policy and says to keep it in place to see a Mac where an update restores the
    // file; the PR changes Fleet's it-and-security configuration (its Workstations and Testing and QA fleets).
    assert.doesNotMatch(text, /Macs that Fleet manages/i, `${f}: not every Mac Fleet manages`);
    assert.match(text, /Where an administrator runs Fleet's policy for this incident\b/, `${f}: where the policy runs`);
    assert.ok(text.includes('fleetdm.com/guides/find-and-fix-emudhra-intermediate-ca-exposure'), `${f}: Fleet's guide`);
    assert.match(text, /Fleet's own configuration for its own Macs\b[^.]*\bruns the fix again\b/, `${f}: whose automation the PR is`);
  }
  // the docs' list of other tools: "managed Macs already have it" said the same of every managed Mac, and "Zentral checks
  // hourly" left out that hourly is its post's advice during the incident, the default being once a day (read 31 Oct)
  const docs = readFileSync(join(ROOT, 'docs', 'NOTEBOOK.md'), 'utf8').replace(/\s+/g, ' ');
  assert.doesNotMatch(docs, /managed Macs already have it/);
  assert.doesNotMatch(docs, /\) checks hourly\b/);
  assert.match(docs, /\bhourly during the incident rather than its default of once a day\b/);
  assert.match(docs, /zentral\.com\/resources\/blog\/20261023_emudhra_ca_compromise/);
  // a tool said to do the same is named with a link to it: "Jamf extension attributes do the same" had none
  assert.doesNotMatch(readFileSync(join(ROOT, 'docs', 'NOTEBOOK.md'), 'utf8'), /Jamf/);
});

// ---------------------------------------------------------------------------------------------------------------------
// the deadline: a performance defect here is a correctness defect. The promise is that the run answers, or says
// UNKNOWN; a forged file that holds the summary, --json or the exit code for minutes has stopped it answering.

test('a forged notebook and a bundle at their caps are answered in milliseconds, not minutes', async () => {
  // A sibling tool with no cap and a per-entry search took minutes over a forged file of a few megabytes (door memory
  // v0, 31 Oct). Here it is the two SIZE caps that bound the work -- MAX_NOTEBOOK (256 KB) and MAX_BUNDLE (8 MB) -- and
  // nothing held either of them, or the time they buy. (MAX_ENTRIES is a cap on how much history is kept, not a
  // deadline: inside 256 KB the entry loop is short whatever its position.) The shapes below are the worst found by
  // hand against this reader: the ones that make a regex or a loop do its most work per byte. Measured on this Mac,
  // the slowest is 19 ms; the ceiling is loose enough for a slow or loaded machine and still far from "the tool has
  // stopped answering". A quadratic rewrite of either reader, or a cap raised, fails here.
  const { measureBundle, readNotebook, FORMAT, VERSION } = await import(LIB);
  const CEILING = 5000;
  const MB = 1024 * 1024, KB = 1024;
  const at = (name, text) => { const p = join(folder('budget'), name); writeFileSync(p, text, { mode: 0o600 }); return p; };
  const took = (fn) => { const t = process.hrtime.bigint(); const r = fn(); return { ms: Number(process.hrtime.bigint() - t) / 1e6, r }; };

  // a bundle just under the 8 MB cap, in the shapes that cost the reader most per byte: one unterminated block over the
  // whole file, a file that is nothing but BEGIN lines (299,589 of them), and a long greedy run for the counting regex
  const bundles = {
    'one BEGIN, 8 MB of base64, no END': '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(8 * MB - 100),
    'BEGIN lines all the way down': '-----BEGIN CERTIFICATE-----\n'.repeat(Math.floor((8 * MB - 100) / 28)),
    'an END cut one dash short': '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(8 * MB - 200) + '\n-----END CERTIFICATE----',
    'a BEGIN every 1,000 bytes': ('-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(1000)).repeat(Math.floor((8 * MB - 100) / 1028)),
    'the counting regex backtracking': ('-----BEGIN ' + 'C'.repeat(1000)).repeat(Math.floor((8 * MB - 100) / 1011)),
    'nothing but line breaks after a BEGIN': '-----BEGIN CERTIFICATE-----\n' + '\n'.repeat(8 * MB - 100),
  };
  for (const [name, text] of Object.entries(bundles)) {
    const { ms, r } = took(() => measureBundle(at('cert.pem', text), ROOTS));
    assert.ok(ms < CEILING, `${name}: ${ms.toFixed(0)} ms, over the ${CEILING} ms ceiling`);
    assert.equal(r.measured, true, name);
  }

  // a notebook just under the 256 KB cap: the most entries it takes, each with the longest paths and the most
  // fingerprints that still fit
  const fpAt = (i) => Array.from({ length: 32 }, (_, k) => ((i + k) % 256).toString(16).padStart(2, '0').toUpperCase()).join(':');
  const checked = Array.from({ length: 16 }, (_, i) => fpAt(i));
  const readingAt = () => ({ at: '2026-10-27T09:30:00.000Z', sha256: '0'.repeat(64), size: 1, certificates: 1, checked, present: [] });
  const entryAt = (i, pathLen) => ({ incident: 'emudhra-2026-10', path: `/${'x'.repeat(pathLen)}${i}`, last: readingAt(), clean: readingAt() });
  const nbText = (entries, over = {}) => `${JSON.stringify({ format: FORMAT, version: VERSION, about: 'forged by the test', entries, ...over }, null, 1)}\n`;
  const books = {
    '64 entries, each path 500 bytes': nbText(Array.from({ length: 64 }, (_, i) => entryAt(i, 500))),
    '64 entries, 16 fingerprints each': nbText(Array.from({ length: 64 }, (_, i) => entryAt(i, 10))),
    // as many entries as 256 KB takes, so the entry loop is as long as the cap allows
    'as many entries as the size cap takes': nbText(Array.from({ length: 20000 }, (_, i) => ({ incident: 'emudhra-2026-10', path: `/x${i}`, last: null, clean: null }))),
    'thousands of unknown keys': `{\n "format": "${FORMAT}",\n "version": 1,\n${Array.from({ length: 4000 }, (_, i) => ` "k${i}": 1`).join(',\n')}\n}\n`,
  };
  for (const [name, text] of Object.entries(books)) {
    const { ms } = took(() => readNotebook(at('notebook.json', text)));
    assert.ok(ms < CEILING, `${name}: ${ms.toFixed(0)} ms, over the ${CEILING} ms ceiling`);
  }

  // and the caps themselves, which the budget above rests on: a file over 256 KB is refused by its size, before it is
  // parsed at all, and an entry list over 64 is refused as a list
  const big = readNotebook(at('notebook.json', nbText([entryAt(0, 10)], { about: 'x'.repeat(300 * KB) })));
  assert.equal(big.history, null);
  assert.match(big.reason, /^it is larger than 256 KB\b/, big.reason);
  const many = readNotebook(at('notebook.json', nbText(Array.from({ length: 65 }, (_, i) => entryAt(i, 10)))));
  assert.equal(many.history, null);
  assert.match(many.reason, /^its list of entries is not valid$/, many.reason);
  // the bundle's cap, in the same place: over 8 MB it is not read, and the reader says so rather than reading on
  const over = measureBundle(at('cert.pem', 'A'.repeat(8 * MB + 1)), ROOTS);
  assert.equal(over.measured, false);
  assert.match(over.reason, /larger than 8 MB$/, over.reason);

  // the whole command, with a forged notebook at the cap and a bundle at the cap, still answers: the summary, the
  // --json and the exit code all arrive, inside the time a person would wait
  const d = folder('budget-cli'), nb = join(d, 'notebook.json');
  writeFileSync(nb, nbText(Array.from({ length: 64 }, (_, i) => entryAt(i, 500))), { mode: 0o600 });
  const cert = join(dir, `budget-${n++}.pem`);
  writeFileSync(cert, '-----BEGIN CERTIFICATE-----\n'.repeat(Math.floor((8 * MB - 100) / 28)));
  const { ms, r } = took(() => run([...TRUST(), '--notebook', nb], { pre: [OFFLINE, bundleAt(cert)] }));
  assert.equal(r.signal, null, 'it was not killed by the timeout');
  assert.ok(typeof r.code === 'number', 'an exit code arrived');
  assert.ok(book(r), 'the --json notebook key arrived');
  assert.ok(ms < 60000, `the run took ${(ms / 1000).toFixed(1)} s`);
});
