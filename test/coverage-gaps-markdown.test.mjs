// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Deimos AI LLC
// The gap table's cells come from other people's advisories. A "|" is escaped so it can't start a new column; the
// escape character itself has to be escaped too, or "\|" in a source reads as an escaped backslash and a live "|".
import './support/no-real-home.cjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { markdown } from '../scripts/coverage/gap-issues.mjs';

test('a backslash and a pipe in an advisory cannot break out of their table cell', () => {
  const key = 'CVE-2026-1', component = 'a\\|b | c';
  const line = markdown({ complete: true, gaps: [{ key, ids: [key], component, impact: 'x', classes: [], source: 's', releases: [] }] })
    .split('\n').find((l) => l.startsWith(`| ${key} `));
  assert.ok(line);
  // a column break is a pipe behind an even number of backslashes: six cells have seven
  const breaks = [...line.matchAll(/(\\*)\|/g)].filter((m) => m[1].length % 2 === 0).length;
  assert.equal(breaks, 7, line);
});
