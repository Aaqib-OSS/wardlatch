// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// CVE-2026-43284, "Dirty Frag": Linux kernel local root (xfrm ESP in-place decrypt), disclosed 8 May 2026, exploit code
// public (CISA's SSVC: poc), not in CISA's catalog. Its Ubuntu record predates the coverage window, so linux-kernel does
// not name it yet. These tests hold two things:
//   DF1/DF2: every standard Ubuntu kernel package that Ubuntu's own record names is already caught by the linux-kernel
//     data: a kernel below Ubuntu's Dirty Frag fix is below a later fix in the data (EXPOSED), and a package Ubuntu
//     lists with no fix carries unfixed flaws in the data (never SAFE). Ubuntu's rows are in
//     test/support/fixtures/ubuntu-cve-2026-43284.json, read from OSV's API.
//   DF3: the record is kept in scope however old (scripts/coverage/ubuntu.mjs BEFORE_WINDOW), so the next refresh and
//     ubuntu-data run name it in linux-kernel.json with Ubuntu's own fixed versions.
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { stateAt, indices, debCompare } from '../lib/ubuntu.mjs';
import { scopeOf, BEFORE_WINDOW } from '../scripts/coverage/ubuntu.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const kernel = JSON.parse(readFileSync(join(ROOT, 'lib', 'incidents', 'linux-kernel.json'), 'utf8'));
const DF = JSON.parse(readFileSync(join(ROOT, 'test', 'support', 'fixtures', 'ubuntu-cve-2026-43284.json'), 'utf8'));

test('DF0 the fixture is Ubuntu\'s record for CVE-2026-43284, rated high, with fixed and unfixed kernel packages', () => {
  assert.equal(DF.id, 'UBUNTU-CVE-2026-43284');
  assert.equal(DF.priority, 'high');
  assert.ok(DF.rows.filter((r) => r.fixed).length >= 50 && DF.rows.filter((r) => !r.fixed).length >= 50, 'both kinds, in numbers');
});

test('DF1 a kernel just below Ubuntu\'s Dirty Frag fix is below a later fix in the linux-kernel data, for every package Ubuntu fixed', () => {
  let n = 0;
  for (const r of DF.rows.filter((x) => x.fixed)) {
    const pkg = kernel.series[r.series]?.packages?.[r.package];
    assert.ok(pkg, `${r.series} ${r.package}: in the data`);
    // `~` sorts before everything in a Debian version: the newest build without the fix
    const s = stateAt(pkg, `${r.fixed}~`);
    assert.ok(s.missing.length > 0, `${r.series} ${r.package} ${r.fixed}~: the data says it lacks no fix, so it would read SAFE`);
    n++;
  }
  assert.ok(n >= 50);
  // the control: a kernel at the newest fix in the data lacks none of them
  const top = kernel.series['24.04'].packages.linux.fixed.map(([v]) => v).sort(debCompare).at(-1);
  assert.equal(stateAt(kernel.series['24.04'].packages.linux, top).missing.length, 0);
});

test('DF2 a package Ubuntu lists with no Dirty Frag fix carries unfixed flaws in the data, so it reads REVIEW at best, never SAFE', () => {
  for (const r of DF.rows.filter((x) => !x.fixed)) {
    const pkg = kernel.series[r.series]?.packages?.[r.package];
    assert.ok(pkg, `${r.series} ${r.package}: in the data`);
    assert.ok(indices(pkg.unfixed).length > 0, `${r.series} ${r.package}: no unfixed flaw in the data, so a kernel past every fix would read SAFE`);
  }
});

test('DF3 CVE-2026-43284 is kept in scope however old its record; another old record is not', () => {
  assert.ok(BEFORE_WINDOW.has('CVE-2026-43284') && BEFORE_WINDOW.get('CVE-2026-43284').length > 12);
  const rec = (cve) => ({ id: `UBUNTU-${cve}`, upstream: [cve], published: '2026-05-08T08:16:00Z', severity: [{ type: 'Ubuntu', score: 'high' }], affected: [{ package: { name: 'linux' } }] });
  const opts = { since: '2026-06-09', kev: new Set() };
  assert.equal(scopeOf(rec('CVE-2026-43284'), opts)?.cve, 'CVE-2026-43284');
  assert.equal(scopeOf(rec('CVE-2026-43285'), opts), null, 'the control: an old record not named stays out');
});
