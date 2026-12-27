// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ScanStore, childrenOf, nodePath, type Filter } from '../src/store.ts';

const everything: Filter = { text: '', hidden: new Set() };
const hit = (path: string, status = 200, size = 1) => `${JSON.stringify({ t: 'hit', path, status, size })}\n`;
const shown = (s: ScanStore, filter = everything) => s.visibleRows(filter).map(nodePath);

test('hits become a sorted tree, directories first', () => {
  const s = new ScanStore();
  s.begin();
  s.ingest(hit('/z') + hit('/a') + hit('/m/x/deep') + hit('/a/b'));
  assert.deepEqual(shown(s), ['/a', '/a/b', '/m', '/m/x', '/m/x/deep', '/z']);
  assert.deepEqual(s.allNodes().map(nodePath), shown(s));
  assert.equal(s.nodeCount, 6);
});

test('a repeated hit updates the node and the counters', () => {
  const s = new ScanStore();
  s.ingest(hit('/a', 200) + hit('/a', 403, 7));
  assert.equal(s.nodeCount, 1);
  assert.deepEqual(s.classCounts, { '2xx': 0, '3xx': 0, '4xx': 1, '5xx': 0 });
  assert.equal(childrenOf(s.root)[0].size, 7);
});

test('names stay unique in long lists, also after the scan has finished', () => {
  const s = new ScanStore();
  s.begin();
  const all = Array.from({ length: 100 }, (_, i) => hit(`/d/f${i}`)).join('');
  s.ingest(all + all);
  s.finish('done');
  s.ingest(all + hit('/d/late'));
  assert.equal(s.nodeCount, 102);
});

test('filters and collapsed folders', () => {
  const s = new ScanStore();
  s.ingest(hit('/api/Users') + hit('/api/keys', 403) + hit('/top'));
  s.setOpen(childrenOf(s.root)[0], false);
  assert.deepEqual(shown(s), ['/api', '/top']);
  assert.deepEqual(shown(s, { text: 'users', hidden: new Set() }), ['/api', '/api/Users']);
  s.setAllOpen(true);
  assert.deepEqual(shown(s, { text: '', hidden: new Set(['2xx'] as const) }), ['/api', '/api/keys']);
});

test('versions move only for the part that changed', () => {
  const s = new ScanStore();
  s.begin();
  const { treeVersion, logVersion } = s;
  s.ingest('{"t":"log","msg":"hello"}\nnot json\n');
  s.finish('done');
  assert.equal(s.treeVersion, treeVersion);
  assert.equal(s.logVersion, logVersion + 1);
  assert.deepEqual(s.logs, ['hello', 'not json']);
});

test('totals that arrive after the exit still count', () => {
  const s = new ScanStore();
  s.begin();
  s.finish('done');
  s.ingest('{"t":"done","done":50,"total":50,"hits":0,"dropped":0}\n');
  assert.equal(s.stats.done, 50);
  assert.ok(s.stats.rps > 0);
});

test('crashes are counted and logged', () => {
  const s = new ScanStore();
  s.begin();
  s.ingest(`${JSON.stringify({ t: 'crash', msg: 'The target went down: /x' })}\n`);
  assert.equal(s.stats.crashes, 1);
  assert.deepEqual(s.logs, ['The target went down: /x']);
});
