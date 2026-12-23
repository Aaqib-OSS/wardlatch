// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// A check whose only source is a container engine's image list (TeamCity, Kestra) said SAFE with nothing read. Up to
// 1.2.0, with Docker stopped or --no-containers, it printed "SAFE none of the usual folders exist here", naming folders
// that were on disk, and exited 0. No engine read is no evidence, and no evidence is never SAFE.
import './support/no-real-home.cjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { enginesOffPath, ENGINE_DIRS } from '../lib/installs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'wardlatch.mjs');
const box = realpathSync(mkdtempSync(join(tmpdir(), 'wl-images-')));
after(() => rmSync(box, { recursive: true, force: true }));
const HOME = join(box, 'home'), BARE = join(box, 'bare');
mkdirSync(join(HOME, 'Development'), { recursive: true }); mkdirSync(BARE);
const engine = (name, body) => { const d = join(box, name); mkdirSync(d); writeFileSync(join(d, 'docker'), `#!/bin/sh\n${body}\n`, { mode: 0o755 }); return d; };
const STOPPED = engine('stopped', 'echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2; exit 1');
const DENIED = engine('denied', 'echo "permission denied while trying to connect to the Docker daemon socket" >&2; exit 1');

const ONLY_IMAGES = readdirSync(join(ROOT, 'lib', 'incidents')).filter((f) => f.endsWith('.json'))
  .map((f) => JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', f), 'utf8')))
  .filter((i) => i.type === 'installs' && (i.dockerDigests || i.dockerVersions) && !i.versionFiles && !i.sitePackages && !i.pyLockfiles && !i.tmpTrace).map((i) => i.id);
const run = (id, dir, args = [], home = HOME) => {
  const r = spawnSync(process.execPath, [BIN, '--json', '--incident', id, ...args], { encoding: 'utf8', env: { HOME: home, PATH: `${dir}:/usr/bin:/bin` } });
  return { code: r.status, text: r.stdout, rows: JSON.parse(r.stdout).results.filter((x) => x.incident === id) };
};

test('IS0 the image-only checks are found from the incident files, so a new one is covered here too', () => {
  for (const id of ['teamcity-2026-08', 'teamcity-2026-12', 'kestra-2026-09']) assert.ok(ONLY_IMAGES.includes(id), id);
});

for (const id of ONLY_IMAGES) {
  test(`IS1 ${id}: a stopped engine is REVIEW, with no SAFE beside it, and exit 0 (owner, 23 Oct 2026)`, () => {
    for (const args of [[], ['--paths', join(HOME, 'Development')]]) {
      const r = run(id, STOPPED, args);
      assert.deepEqual(r.rows.map((x) => x.status), ['REVIEW'], r.text);
      assert.match(r.rows[0].reason, /not running, so its local images were not checked/);
      assert.equal(r.code, 0);
    }
  });
  test(`IS2 ${id}: --no-containers says the images were not checked, never SAFE`, () => {
    const r = run(id, STOPPED, ['--no-containers']);
    assert.deepEqual(r.rows.map((x) => x.status), ['REVIEW'], r.text);
    assert.match(r.rows[0].reason, /were not checked \(--no-containers\)/);
  });
  test(`IS3 ${id}: an engine that refuses is UNKNOWN and exit 2, with no SAFE beside it`, () => {
    const r = run(id, DENIED);
    assert.deepEqual([...new Set(r.rows.map((x) => x.status))], ['UNKNOWN'], r.text);
    assert.equal(r.code, 2);
  });
  test(`IS4 ${id}: no result says a folder is missing when it is there`, () => {
    for (const d of [STOPPED, DENIED]) assert.doesNotMatch(run(id, d).text, /none of the usual folders exist here|none of the folders given/);
  });
}

test('IS5 no usual folder on disk and a stopped engine is still not SAFE for an image-only check', () => {
  assert.deepEqual(run('teamcity-2026-12', STOPPED, [], BARE).rows.map((x) => x.status), ['REVIEW']);
});

// Every pair of states for the two engines: one unread engine, and the other's empty list must not become the all-clear
const STATES = {
  stopped: 'echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2; exit 1',
  denied: 'echo "permission denied while trying to connect to the Docker daemon socket" >&2; exit 1',
  unreadable: 'echo "no digests here"', empty: 'exit 0', other: `echo "alpine:3@sha256:${'a'.repeat(64)}"`,
};
for (const id of ONLY_IMAGES) {
  test(`IS6 ${id}: SAFE only when every engine was read, over all ${Object.keys(STATES).length ** 2} pairs of docker and podman`, () => {
    for (const [d, db] of Object.entries(STATES)) for (const [p, pb] of Object.entries(STATES)) {
      const dir = join(box, `${id}-${d}-${p}`); mkdirSync(dir);
      for (const [n, b] of [['docker', db], ['podman', pb]]) writeFileSync(join(dir, n), `#!/bin/sh\n${b}\n`, { mode: 0o755 });
      const read = (x) => ['empty', 'other'].includes(x);
      const r = run(id, dir), got = r.rows.map((x) => x.status);
      assert.equal(got.includes('SAFE'), read(d) && read(p), `docker ${d}, podman ${p}: ${got}`);
      assert.equal(r.code, ['denied', 'unreadable'].some((x) => [d, p].includes(x)) ? 2 : 0, `docker ${d}, podman ${p}: exit ${r.code}`);
    }
  });
}

test('IS7 an engine installed off PATH is found by its usual places, and one already on PATH is not named again', () => {
  const dir = join(box, 'usual'); mkdirSync(dir); writeFileSync(join(dir, 'docker'), '#!/bin/sh\nexit 9\n', { mode: 0o755 });
  assert.deepEqual(enginesOffPath([], [join(box, 'nowhere'), dir]), [{ engine: 'docker', path: join(dir, 'docker') }]);
  assert.deepEqual(enginesOffPath(['docker'], [dir]), []);
});

test('IS8 with an engine in a usual place and not on PATH, the scan says so and never SAFE', (t) => {
  const bare = join(box, 'emptypath'); mkdirSync(bare);
  if (!enginesOffPath([], ENGINE_DIRS).length) return t.skip('no docker or podman in a usual place on this machine');
  const r = spawnSync(process.execPath, [BIN, '--json', '--incident', 'teamcity-2026-12'], { encoding: 'utf8', env: { HOME, PATH: bare } });
  const rows = JSON.parse(r.stdout).results;
  assert.ok(rows.length && rows.every((x) => x.status === 'REVIEW'), r.stdout);
  assert.match(rows[0].reason, /not on this PATH, so its local images were not checked/);
});
