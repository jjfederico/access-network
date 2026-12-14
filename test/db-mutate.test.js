'use strict';
// db.pmMutate against a fake pg Pool: `save: false` / `null` must never write,
// and a non-array `save` must never wipe the list.
const assert = require('assert');
const Module = require('module');
const rows = {};
let updates = 0;
class FakeClient {
  async query(sql, args) {
    if (/^INSERT INTO pm_store/.test(sql)) { if (!(args[0] in rows)) rows[args[0]] = []; return { rows: [] }; }
    if (/^SELECT v FROM pm_store/.test(sql)) return { rows: [{ v: JSON.parse(JSON.stringify(rows[args[0]] || [])) }] };
    if (/^UPDATE pm_store/.test(sql)) { updates++; rows[args[0]] = JSON.parse(args[1]); return { rows: [] }; }
    return { rows: [] };
  }
  release() {}
}
class FakePool { async connect() { return new FakeClient(); } async query() { return { rows: [] }; } }
const orig = Module._load;
Module._load = function (r) { if (r === 'pg') return { Pool: FakePool }; return orig.apply(this, arguments); };
process.env.DATABASE_URL = 'postgres://localhost/test';
const db = require('../db');
Module._load = orig;

(async () => {
  rows.k1 = [{ id: 'a' }, { id: 'b' }];
  let r = await db.pmMutate('k1', () => ({ save: false, result: 'x' }));
  assert.strictEqual(r, 'x');
  assert.deepStrictEqual(rows.k1, [{ id: 'a' }, { id: 'b' }], 'save:false never wipes the list');
  assert.strictEqual(updates, 0, 'save:false never writes');
  await db.pmMutate('k1', () => ({ save: null }));
  assert.strictEqual(rows.k1.length, 2, 'save:null never wipes');
  await db.pmMutate('k1', () => ({ save: 'oops' }));
  assert.strictEqual(rows.k1.length, 2, 'a non-array save keeps the list');
  await db.pmMutate('k1', arr => { arr.push({ id: 'c' }); return {}; });
  assert.strictEqual(rows.k1.length, 3, 'default saves the mutated array');
  await db.pmMutate('k1', arr => ({ save: arr.filter(x => x.id !== 'a') }));
  assert.deepStrictEqual(rows.k1.map(x => x.id), ['b', 'c'], 'explicit array replaces');
  console.log('db mutate tests ok');
})().catch(e => { console.error(e); process.exit(1); });
