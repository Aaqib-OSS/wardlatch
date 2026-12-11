// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// teamcity-2026-12: JetBrains TeamCity, CVE-2026-136858 (CVSS 9.1, CISA KEV 10 Dec 2026). All On-Premises versions are
// affected; fixed in 2026.1.7, 2026.2.3 and 2026.3, and by a security patch plugin for 2021.2 and later that leaves the
// version unchanged. A local jetbrains/teamcity-server image is judged by its tag: below the fix from 2021.2 is REVIEW
// (the plugin lives on the server, not in the image), before 2021.2 EXPOSED, fixed releases silent, no release REVIEW.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkImages } from '../lib/installs.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const INC = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'teamcity-2026-12.json'), 'utf8'));
const D = '@sha256:' + 'b'.repeat(64);
const judge = (...names) => checkImages(INC, { docker: names.map((n) => n + D) }).map((r) => [r.what.replace(D, ''), r.status]);
const one = (name) => { const r = checkImages(INC, { docker: [name + D] }); assert.equal(r.length, 1, JSON.stringify(r)); return r[0]; };

test('TC1 the fixed releases, and every later one, are silent: 2026.1.7, 2026.2.3, 2026.3 (and its revision tags), 2026.4', () => {
  assert.deepEqual(judge('jetbrains/teamcity-server:2026.1.7', 'jetbrains/teamcity-server:2026.1.8-linux', 'jetbrains/teamcity-server:2026.2.3',
    'jetbrains/teamcity-server:2026.2.4', 'jetbrains/teamcity-server:2026.3', 'jetbrains/teamcity-server:2026.3-r1',
    'docker.io/jetbrains/teamcity-server:2026.3.1-linux-arm64', 'jetbrains/teamcity-server:2026.4'), []);
});

test('TC2 below the fix on 2021.2 or later is REVIEW, never SAFE and never EXPOSED: the patch plugin can\'t be seen from the image', () => {
  assert.deepEqual(judge('jetbrains/teamcity-server:2026.1.6', 'jetbrains/teamcity-server:2026.1', 'jetbrains/teamcity-server:2026.2.2',
    'jetbrains/teamcity-server:2026.2', 'jetbrains/teamcity-server:2025.11.7-linux', 'jetbrains/teamcity-server:2021.2'), [
    ['jetbrains/teamcity-server:2026.1.6', 'REVIEW'], ['jetbrains/teamcity-server:2026.1', 'REVIEW'], ['jetbrains/teamcity-server:2026.2.2', 'REVIEW'],
    ['jetbrains/teamcity-server:2026.2', 'REVIEW'], ['jetbrains/teamcity-server:2025.11.7-linux', 'REVIEW'], ['jetbrains/teamcity-server:2021.2', 'REVIEW'],
  ]);
  const r = one('jetbrains/teamcity-server:2026.2.2');
  assert.match(r.reason, /^TeamCity 2026\.2\.2 \(CVE-2026-136858: .*\): fixed in 2026\.2\.3; JetBrains' security patch plugin/);
  assert.match(one('jetbrains/teamcity-server:2025.11.7').reason, /no fix for the 2025\.11 line.*security patch plugin/);
});

test('TC3 before 2021.2 there is no fix and no patch plugin: EXPOSED', () => {
  assert.deepEqual(judge('jetbrains/teamcity-server:2021.1.4', 'jetbrains/teamcity-server:2020.2.4', 'jetbrains/teamcity-server:2021.1'), [
    ['jetbrains/teamcity-server:2021.1.4', 'EXPOSED'], ['jetbrains/teamcity-server:2020.2.4', 'EXPOSED'], ['jetbrains/teamcity-server:2021.1', 'EXPOSED'],
  ]);
  assert.match(one('jetbrains/teamcity-server:2021.1.4').reason, /no fix for the 2021\.1 line \(end of life\)/);
});

test('TC4 a tag that names no release, or a pre-release of a fixed one, is REVIEW; other repositories are not this check\'s', () => {
  assert.deepEqual(judge('jetbrains/teamcity-server:latest', 'jetbrains/teamcity-server', 'jetbrains/teamcity-server:2026.3-eap1',
    'jetbrains/teamcity-server:2026.3-rc', 'jetbrains/teamcity-server:EAP'), [
    ['jetbrains/teamcity-server:latest', 'REVIEW'], ['jetbrains/teamcity-server', 'REVIEW'], ['jetbrains/teamcity-server:2026.3-eap1', 'REVIEW'],
    ['jetbrains/teamcity-server:2026.3-rc', 'REVIEW'], ['jetbrains/teamcity-server:EAP', 'REVIEW'],
  ]);
  assert.match(one('jetbrains/teamcity-server:latest').reason, /does not say which release.*CVE-2026-136858: fixed in 2026\.1\.7, 2026\.2\.3 and 2026\.3/);
  assert.deepEqual(judge('jetbrains/teamcity-agent:2026.1.6', 'someone/teamcity-server:2020.1', 'jetbrains/teamcity-minimal-agent:2020.1'), []);
});

test('TC5 the incident carries the facts read from JetBrains, NVD and CISA (11 Dec 2026)', () => {
  assert.deepEqual(INC.dockerVersions[0].fixedIn, ['2026.1.7', '2026.2.3', '2026.3']);
  assert.equal(INC.dockerVersions[0].reviewFrom.version, '2021.2');
  assert.deepEqual(INC.kev, [{ cve: 'CVE-2026-136858', vendorProject: 'JetBrains', product: 'TeamCity', dateAdded: '2026-12-10', dueDate: '2026-12-13' }]);
  assert.equal(INC.fixPublished.date, null); // after the fix-date register's cut-off, as teamviewer-2026-12
  assert.match(INC.fixPublished.why, /2 Dec 2026/);
  assert.match(INC.summary, /JetBrains \(2 Dec 2026\)/);
});
