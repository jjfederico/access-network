'use strict';
// Audit batch 1: saved searches are private (never touch the public client
// need) and alert on new deals; test accounts' client needs stay hidden from
// other members; the admin members list carries a read-only suspects report.
const assert = require('assert');
const { store, call } = require('./server-harness');

const PDF = 'data:application/pdf;base64,' + Buffer.from('%PDF-1.4 seller-signed authorization ' + 'x'.repeat(4000)).toString('base64');
const now = new Date().toISOString();
const prof = (email, name, extra) => Object.assign({ email, name, brokerage: 'Example Realty', license: '654321', status: 'approved', state: 'MA', approvedAt: now, createdAt: now, exemptGiveGet: true }, extra || {});
const poster = { email: 'poster@example.com', role: 'member', status: 'approved' };
const saver = { email: 'saver@example.com', role: 'member', status: 'approved' };
const tester = { email: 'tester@example.com', role: 'member', status: 'approved' };
const admin = { email: 'owner@example.com', role: 'owner', status: 'approved' };

(async () => {
  store.pm_profiles = [prof(poster.email, 'Pat Poster'), prof(saver.email, 'Sam Saver'), prof(tester.email, 'Tess Tester', { testAccount: true }), prof(admin.email, 'Owner'),
    prof('zero@example.com', 'Zed Zero', { license: '00000000', phone: '000-000-0000' }), prof('dup@example.com', 'Pat Poster')];
  store.pm_buyboxes = [];

  // ── saved search: separate from the public client need ──────────────────
  let r = await call('post', '/api/pm/saved-search', { name: 'Worcester multis', filters: { types: ['Multifamily'], q: 'worcester' } }, saver);
  assert.ok(r.body.ok && r.body.search && r.body.search.id, JSON.stringify(r.body));
  assert.strictEqual((store.pm_buyboxes || []).length, 0, 'saving a search never creates or overwrites a client need');
  r = await call('post', '/api/pm/saved-search', { name: 'Everything', filters: {} }, saver);
  assert.ok(r.body.ok, 'a search with no filters still saves (old code failed with empty_box)');
  r = await call('get', '/api/pm/saved-searches', {}, saver);
  assert.strictEqual(r.body.searches.length, 2);
  r = await call('get', '/api/pm/saved-searches', {}, poster);
  assert.strictEqual(r.body.searches.length, 0, 'saved searches are private to their owner');
  const everything = (store.pm_saved_searches || []).find(s => s.name === 'Everything');
  r = await call('post', '/api/pm/saved-search/delete', { id: everything.id }, poster);
  assert.ok(!r.body.ok || (store.pm_saved_searches || []).some(s => s.id === everything.id), 'another member cannot delete my search');
  r = await call('post', '/api/pm/saved-search/delete', { id: everything.id }, saver);
  assert.ok(r.body.ok && !(store.pm_saved_searches || []).some(s => s.id === everything.id));

  // ── a matching new deal alerts the saver, once ──────────────────────────
  r = await call('post', '/api/pm/listing', { city: 'Worcester', area: 'Main South', address: '12 Example St, Worcester, MA', price: '750000', propType: 'Multifamily', notes: 'Six units.', mlsPinAck: 'coming_soon', sellerForm: { name: 'signed.pdf', url: PDF } }, poster);
  assert.ok(r.body.ok, JSON.stringify(r.body));
  const alerts = (store.pm_notifs || []).filter(n => n.to === saver.email && /saved search/.test(n.text));
  assert.strictEqual(alerts.length, 1, 'one saved-search alert for the matching deal');
  assert.ok(!(store.pm_notifs || []).some(n => n.to === poster.email && /saved search/.test(n.text)), 'no alert to the poster');
  r = await call('post', '/api/pm/listing', { city: 'Newton', area: 'Newton Centre', address: '9 Other Rd, Newton, MA', price: '1295000', propType: 'Single-family', notes: 'House.', mlsPinAck: 'coming_soon', sellerForm: { name: 'signed.pdf', url: PDF } }, poster);
  assert.ok(r.body.ok);
  assert.strictEqual((store.pm_notifs || []).filter(n => n.to === saver.email && /saved search/.test(n.text)).length, 1, 'a non-matching deal does not alert');

  // ── client needs from a test account stay hidden from other members ──────
  store.pm_buyboxes = [
    { id: 'B1', owner: poster.email, propType: 'Multifamily', markets: 'Boston', notes: 'real need', createdAt: now },
    { id: 'B2', owner: tester.email, propType: 'Multifamily', markets: 'Boston', notes: 'TEST need', createdAt: now }
  ];
  const needs = async u => (await call('get', '/api/pm/needs', {}, u)).body.needs || [];
  let ns = await needs(saver);
  assert.ok(ns.some(n => n.notes === 'real need'), 'real member need shows');
  assert.ok(!ns.some(n => n.notes === 'TEST need'), 'test account need hidden from other members');
  ns = await needs(tester);
  assert.ok(ns.some(n => n.notes === 'TEST need' && n.mine), 'test account still sees its own need');

  // ── admin suspects report (read-only) ────────────────────────────────────
  const before = JSON.stringify(store.pm_profiles);
  r = await call('get', '/api/pm/admin/members', {}, admin);
  const sus = r.body.suspects || [];
  const why = e => ((sus.find(s => s.email === e) || {}).why || []).join(' | ');
  assert.ok(/license is all zeros/.test(why('zero@example.com')) && /phone is all zeros/.test(why('zero@example.com')));
  assert.ok(/same name/.test(why('dup@example.com')) && /same name/.test(why(poster.email)));
  assert.ok(!sus.some(s => s.email === tester.email), 'already-marked test accounts are not re-listed');
  assert.ok(!sus.some(s => s.email === saver.email), 'a normal member is not flagged');
  assert.strictEqual(JSON.stringify(store.pm_profiles), before, 'the report changes nothing');
  r = await call('get', '/api/pm/admin/members', {}, saver);
  assert.ok(r.status === 403 || !r.body.suspects, 'members never see the report');

  // ── daily license email can be paused (and resumed) by the owner only ─────
  const { sent } = require('./server-harness');
  assert.strictEqual((await call('post', '/api/pm/admin/license-reminder', { paused: true }, saver)).status, 403);
  r = await call('post', '/api/pm/admin/license-reminder', { paused: true }, admin);
  assert.ok(r.body.ok && r.body.paused === true);
  assert.strictEqual((await call('get', '/api/pm/admin/members', {}, admin)).body.licenseReminderPaused, true);
  sent.length = 0;
  r = await call('all', '/api/pm/cron', {}, admin);
  assert.ok(r.body.licenseReminder && r.body.licenseReminder.paused === true, JSON.stringify(r.body.licenseReminder));
  assert.ok(!sent.some(e => /license/i.test(e.subject) && /to check/.test(e.subject)), 'no license email while paused');
  r = await call('post', '/api/pm/admin/license-reminder', { paused: false }, admin);
  assert.ok(r.body.ok && r.body.paused === false);

  // ── homepage copy ────────────────────────────────────────────────────────
  const fs = require('fs'), path = require('path');
  const idx = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  assert.ok(!/free,? forever/i.test(idx), 'no "free, forever" next to a $25 price');
  assert.ok(/href="#contact"/.test(idx) && /info@axessre\.com/.test(idx), 'contact is a real link with an email fallback');
  assert.ok(/STAT_MIN=10/.test(idx), 'live counters wait for 10 live deals');
  console.log('batch1 tests ok');
})().catch(e => { console.error(e); process.exit(1); });
