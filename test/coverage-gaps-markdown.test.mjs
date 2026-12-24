// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The gap table's cells come from other people's advisories. A "|" is escaped so it can't start a new column; the
// escape character itself has to be escaped too, or "\|" in a source reads as an escaped backslash and a live "|".
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { markdown, mustFail, WAITING_MAX } from '../scripts/coverage/gap-issues.mjs';

test('a backslash and a pipe in an advisory cannot break out of their table cell', () => {
  const key = 'CVE-2026-1', component = 'a\\|b | c';
  const line = markdown({ complete: true, gaps: [{ key, ids: [key], component, impact: 'x', classes: [], source: 's', releases: [] }] })
    .split('\n').find((l) => l.startsWith(`| ${key} `));
  assert.ok(line);
  // a column break is a pipe behind an even number of backslashes: six cells have seven
  const breaks = [...line.matchAll(/(\\*)\|/g)].filter((m) => m[1].length % 2 === 0).length;
  assert.equal(breaks, 7, line);
});

const gap = (source, extra = {}) => ({ key: `K-${source}`, source, classes: ['malicious'], component: 'c', impact: 'i', ...extra });
const failed = (gaps, extra = {}) => ({ complete: true, ok: false, gaps, expired: [], badDeclines: [], ...extra });

test('the sweep: new records in the regenerated lists are a warning, and only up to the limit', () => {
  for (const s of ['osv-malicious', 'osv-ghsa', 'osv-ubuntu']) assert.deepEqual(mustFail(failed([gap(s)])), [], s);
  assert.deepEqual(mustFail(failed(Array.from({ length: WAITING_MAX }, () => gap('osv-malicious')))), []);
  assert.equal(mustFail(failed(Array.from({ length: WAITING_MAX + 1 }, () => gap('osv-malicious')))).length, 1);
  assert.deepEqual(mustFail({ complete: true, ok: true, gaps: [] }), []);
});

test('the sweep still fails on everything that cannot wait, even beside records that can', () => {
  for (const s of ['apple-macos', 'cisa-kev', 'cert-vu', 'chrome-releases', 'gitlab-releases', 'a-source-added-later', undefined]) {
    assert.equal(mustFail(failed([gap('osv-malicious'), gap(s)])).length, 1, String(s));
  }
  for (const s of ['osv-malicious', 'osv-ghsa', 'osv-ubuntu']) {
    assert.equal(mustFail(failed([gap(s, { classes: ['linux', 'exploited'] })])).length, 1, `${s} exploited`);
    assert.equal(mustFail(failed([gap(s, { kev: { dateAdded: '2026-12-24' } })])).length, 1, `${s} in KEV`);
  }
  assert.equal(mustFail(failed([gap('osv-malicious')], { expired: [{}] })).length, 1, 'an expired decline');
  assert.equal(mustFail(failed([gap('osv-malicious')], { badDeclines: [{}] })).length, 1, 'a malformed decline');
  assert.equal(mustFail(failed([])).length, 1, 'a failure with no gap to explain it');
  assert.equal(mustFail({ complete: false, ok: false, gaps: [] }).length, 1, 'an incomplete read');
  assert.equal(mustFail(null).length, 1, 'no result');
});
