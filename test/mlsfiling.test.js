'use strict';
// MLS PIN Non-MLS Listing Form flow: which listings need it, the deadline
// calendar, the filled form emailed to the agent, the listing hidden until the
// agent taps "I sent it", reminders, and the agreement end date.
const assert = require('assert');
const m = require('../lib/mlsfiling');
const { store, sent, call } = require('./server-harness');

const PDF = 'data:application/pdf;base64,' + Buffer.from('%PDF-1.4 seller-signed authorization ' + 'x'.repeat(4000)).toString('base64');
const now = new Date().toISOString();
const prof = (email, name) => ({ email, name, brokerage: 'Example Realty', license: '654321', status: 'approved', state: 'MA', approvedAt: now, createdAt: now, exemptGiveGet: true });
const poster = { email: 'poster@example.com', role: 'member', status: 'approved' };
const other = { email: 'other@example.com', role: 'member', status: 'approved' };
const admin = { email: 'owner@example.com', role: 'owner', status: 'approved' };
const L = id => store.pm_listings.find(l => l.id === id);
const feedIds = async u => ((await call('get', '/api/pm/feed', {}, u)).body.listings || []).map(l => l.id);
const today = m.todayEt(new Date());
const filing = { start: today, end: m.addDays(today, 90), officeId: 'BB1234', agentId: 'CN5678', owner1: 'Sam Seller' };

(async () => {
  // ── pure ─────────────────────────────────────────────────────────────────
  assert.strictEqual(m.holidayName('2027-04-19'), 'Patriots’ Day');
  assert.strictEqual(m.holidayName('2026-06-19'), 'Juneteenth');
  assert.strictEqual(m.holidayName('2026-11-26'), 'Thanksgiving');
  assert.strictEqual(m.holidayName('2026-12-16'), '');
  assert.strictEqual(m.dueDate('2026-12-15'), '2026-12-16', 'next day');
  assert.strictEqual(m.dueDate('2026-12-24'), '2026-12-26', 'skips Christmas');
  assert.strictEqual(m.dueDate('2027-04-18'), '2027-04-20', 'skips Patriots’ Day');
  assert.strictEqual(m.dueDate('2026-11-25'), '2026-11-27', 'skips Thanksgiving');
  assert.ok(m.filingRequiredFor('Single-family') && m.filingRequiredFor('Condo') && m.filingRequiredFor('Land'));
  assert.ok(m.filingRequiredFor('Multifamily', '3') && m.filingRequiredFor('Multifamily', ''), '2–4 family (or unknown units) is mandatory');
  assert.ok(!m.filingRequiredFor('Multifamily', '6') && !m.filingRequiredFor('Retail / Commercial') && !m.filingRequiredFor('Industrial'), '5+ units and commercial are voluntary');
  const f0 = { required: true, formEmailedAt: new Date(Date.now() - 2 * 3600e3).toISOString(), reminders: [] };
  assert.ok(!m.reminderDue(f0), 'no reminder before 3 hours');
  f0.formEmailedAt = new Date(Date.now() - 3.1 * 3600e3).toISOString(); assert.ok(m.reminderDue(f0), '3-hour reminder');
  f0.reminders = [{}]; assert.ok(!m.reminderDue(f0), 'next one waits for 12 hours');
  f0.formEmailedAt = new Date(Date.now() - 12.1 * 3600e3).toISOString(); assert.ok(m.reminderDue(f0), '12-hour reminder');
  f0.reminders = [{}, {}]; assert.ok(!m.reminderDue(f0)); f0.formEmailedAt = new Date(Date.now() - 24.1 * 3600e3).toISOString(); assert.ok(m.reminderDue(f0), 'then daily');
  assert.ok(!m.reminderDue(Object.assign({}, f0, { agentSentAt: now })), 'stops once sent');
  assert.ok(m.isLate({ required: true, dueAt: new Date(Date.now() - 1000).toISOString() }) && !m.isLate({ required: true, dueAt: new Date(Date.now() + 9e6).toISOString() }));
  const pdf = await m.fillForm({ address: '1 A St, Boston, MA', officeId: 'O1', agentId: 'A1', brokerage: 'B', agentName: 'N', start: '2026-12-14', end: '2027-03-14', owners: [{ name: 'Pat', signedAt: now, consentId: 'C1' }] });
  assert.ok(pdf.slice(0, 5).toString() === '%PDF-' && pdf.length > 10000, 'filled form is a PDF');

  // ── route: choices ──────────────────────────────────────────────────────
  store.pm_profiles = [prof(poster.email, 'Pat Poster'), prof(other.email, 'Olive Other'), prof(admin.email, 'Owner')];
  store.pm_saved_searches = [{ id: 'S1', owner: other.email, name: 'Everything', filters: {}, createdAt: now }];
  const base = { city: 'Quincy', area: 'Wollaston', address: '5 Beach St, Quincy, MA', price: '650000', propType: 'Single-family', notes: 'House.' };
  let r = await call('post', '/api/pm/listing', Object.assign({}, base, { mlsPinAck: 'not_required', sellerForm: { name: 's.pdf', url: PDF } }), poster);
  assert.strictEqual(r.body.error, 'mls_pin_type_mandatory', 'single-family cannot skip MLS PIN as "not required"');
  r = await call('post', '/api/pm/listing', Object.assign({}, base, { propType: 'Retail / Commercial', address: '7 Main St, Quincy, MA', mlsPinAck: 'not_required', sellerForm: { name: 's.pdf', url: PDF } }), poster);
  assert.ok(r.body.ok && r.body.status === 'active', 'commercial may be "not required"');
  r = await call('post', '/api/pm/listing', Object.assign({}, base, { mlsPinAck: 'filed', sellerForm: { name: 's.pdf', url: PDF } }), poster);
  assert.strictEqual(r.body.error, 'agreement_dates_required');
  r = await call('post', '/api/pm/listing', Object.assign({}, base, { mlsPinAck: 'filed', mlsFiling: Object.assign({}, filing, { end: filing.start }), sellerForm: { name: 's.pdf', url: PDF } }), poster);
  assert.strictEqual(r.body.error, 'agreement_dates_order');
  r = await call('post', '/api/pm/listing', Object.assign({}, base, { mlsPinAck: 'filed', mlsFiling: Object.assign({}, filing, { officeId: '' }), sellerForm: { name: 's.pdf', url: PDF } }), poster);
  assert.strictEqual(r.body.error, 'mls_ids_required');

  // ── owner consents in AXESS: e-signed form emailed, listing hidden ──────────
  sent.length = 0; store.pm_notifs = [];
  r = await call('post', '/api/pm/listing', Object.assign({}, base, { mlsPinAck: 'filed', mlsFiling: filing, consent: { mode: 'owner', agree: true, name: 'Pat Poster' } }), poster);
  assert.ok(r.body.ok && r.body.status === 'active', JSON.stringify(r.body));
  const id = r.body.id;
  assert.ok(r.body.mlsFiling && r.body.mlsFiling.pending && r.body.mlsFiling.formEmailedAt && r.body.mlsFiling.dueDate === m.dueDate(today));
  const mail = sent.find(e => e.to === poster.email && /Non-MLS Listing Form/.test(e.subject));
  assert.ok(mail && mail.attachments.length === 1 && Buffer.from(mail.attachments[0].content).slice(0, 5).toString() === '%PDF-', 'form attached to the agent’s email');
  assert.ok(/support@mlspin\.com/.test(mail.html) && /info@axessre\.com/.test(mail.html) && /I sent it/.test(mail.html), 'email says where to send it and to tap I sent it');
  assert.ok(!/compliant|approved by MLS PIN|MLS PIN approved/i.test(mail.html), 'never claims compliance or approval');
  assert.ok(!(await feedIds(other)).includes(id), 'hidden from other members until sent');
  assert.ok((await feedIds(poster)).includes(id), 'lister still sees it');
  assert.strictEqual((await call('get', '/api/pm/listing/' + id, {}, other)).status, 404, 'detail hidden too');
  assert.ok(!(store.pm_notifs || []).some(n => n.to === other.email && n.listingId === id), 'no saved-search alert yet');
  const p = store.pm_profiles.find(x => x.email === poster.email);
  assert.ok(p.mlsOfficeId === 'BB1234' && p.mlsAgentId === 'CN5678', 'IDs remembered for next time');
  const cons = store.pm_consents.find(c => c.listingId === id);
  assert.ok(cons && cons.nonMlsForm === m.FORM_VERSION, 'the consent record notes the Non-MLS form acknowledgment');
  const dl = await call('get', '/api/pm/listing/' + id + '/mls-form', {}, poster);
  assert.ok(Buffer.isBuffer(dl.body) && dl.body.slice(0, 5).toString() === '%PDF-', 'agent can download it again');
  assert.strictEqual((await call('get', '/api/pm/listing/' + id + '/mls-form', {}, other)).status, 403);

  // ── reminders ───────────────────────────────────────────────────────────
  sent.length = 0;
  L(id).mlsFiling.formEmailedAt = new Date(Date.now() - 3.2 * 3600e3).toISOString();
  assert.strictEqual((await call('post', '/api/pm/admin/mls-filings/run', {}, other)).status, 403);
  await call('post', '/api/pm/admin/mls-filings/run', {}, admin);
  assert.strictEqual(L(id).mlsFiling.reminders.length, 1);
  assert.ok(sent.some(e => e.to === poster.email && /^Reminder: send the MLS PIN Non-MLS form/.test(e.subject)), 'reminder email');
  await call('post', '/api/pm/admin/mls-filings/run', {}, admin);
  assert.strictEqual(L(id).mlsFiling.reminders.length, 1, 'no second reminder before it is due');
  L(id).mlsFiling.dueAt = new Date(Date.now() - 1000).toISOString();
  L(id).mlsFiling.formEmailedAt = new Date(Date.now() - 12.5 * 3600e3).toISOString();
  sent.length = 0;
  await call('post', '/api/pm/admin/mls-filings/run', {}, admin);
  assert.ok(sent.some(e => /^Late: /.test(e.subject) && /past MLS PIN’s 24-hour deadline/.test(e.html)), 'late reminder after the deadline');
  const fl = (await call('get', '/api/pm/admin/mls-filings', {}, admin)).body.filings;
  assert.ok(fl.some(x => x.listingId === id && x.pending && x.late && x.agent === 'Pat Poster'), 'admin filings view');
  assert.strictEqual((await call('get', '/api/pm/admin/mls-filings', {}, other)).status, 403);

  // ── I sent it ───────────────────────────────────────────────────────────
  r = await call('post', '/api/pm/listing/mls-sent', { id }, other);
  assert.strictEqual(r.status, 403);
  r = await call('post', '/api/pm/listing/mls-sent', { id }, poster);
  assert.strictEqual(r.body.error, 'confirm_required');
  r = await call('post', '/api/pm/listing/mls-sent', { id, confirm: true }, poster);
  assert.ok(r.body.ok && r.body.live, JSON.stringify(r.body));
  assert.ok((await feedIds(other)).includes(id), 'visible once sent');
  assert.ok(store.pm_notifs.some(n => n.to === other.email && n.listingId === id), 'alerts fire once it is visible');
  assert.ok(L(id).mlsFiling.agentSentLate === true, 'a late send is recorded as late');
  sent.length = 0;
  L(id).mlsFiling.formEmailedAt = new Date(Date.now() - 99 * 3600e3).toISOString();
  await call('post', '/api/pm/admin/mls-filings/run', {}, admin);
  assert.ok(!sent.some(e => e.to === poster.email && /MLS PIN/.test(e.subject)), 'no reminders after I sent it');

  // ── seller consents by link: e-signed on the form, then emailed ─────────────
  sent.length = 0;
  r = await call('post', '/api/pm/listing', Object.assign({}, base, { address: '9 Shore Rd, Quincy, MA', mlsPinAck: 'filed', mlsFiling: filing, consent: { mode: 'seller_link', sellerName: 'Sam Seller', sellerEmail: 'sam@example.org' } }), poster);
  assert.ok(r.body.ok && r.body.status === 'awaiting_consent');
  const id2 = r.body.id;
  assert.ok(!L(id2).mlsFiling.formEmailedAt, 'form waits for the seller');
  const tok = decodeURIComponent((sent.find(e => e.to === 'sam@example.org').html.match(/\/consent\?t=([A-Za-z0-9_%]+)/) || [])[1] || '');
  const info = (await call('get', '/api/consent/info', {}, null, { query: { t: tok } })).body;
  assert.ok(info.nonMls && info.nonMls.text.length === 4 && /electronic signature/.test(info.nonMls.text[3]), 'seller sees the Non-MLS form acknowledgments');
  r = await call('post', '/api/consent/accept', { t: tok, agree: true, name: 'Sam Seller', address: info.address, price: info.price }, null);
  assert.ok(r.body.ok && r.body.live === false, 'seller consent alone does not show it');
  assert.ok(L(id2).mlsFiling.formEmailedAt && sent.some(e => e.to === poster.email && e.attachments.length), 'e-signed form emailed to the agent');
  assert.ok(!(await feedIds(other)).includes(id2));

  // ── switching away from the Non-MLS form, and the agreement end date ───────
  r = await call('post', '/api/pm/listing', { id: id2, mlsPinAck: 'coming_soon' }, poster);
  assert.ok(r.body.ok && L(id2).mlsFiling.required === false && L(id2).mlsFiling.switchedTo === 'coming_soon');
  L(id).agreementEnd = m.addDays(today, -1);
  await call('post', '/api/pm/admin/mls-filings/run', {}, admin);
  assert.ok(L(id).status === 'off' && L(id).withdrawnReason === 'agreement_ended', 'taken down after the agreement ends');
  assert.ok(!(await feedIds(other)).includes(id));
  // ── copy ────────────────────────────────────────────────────────────────
  const fs = require('fs'), path = require('path'), root = path.join(__dirname, '..');
  const c = require('../lib/compliance');
  const ct = c.CONSENT_TEXT.join(' ');
  assert.ok(/seller-directed listing/.test(ct) && /Keeping it off the MLS is my decision/.test(ct) && /Zillow/.test(ct) && !/office exclusive/i.test(ct), 'consent text v3');
  const files = fs.readdirSync(path.join(root, 'public')).filter(f => /\.html$/.test(f)).map(f => 'public/' + f).concat(['server.js', 'lib/mlsfiling.js', 'lib/compliance.js']);
  for (const f of files) {
    const t = fs.readFileSync(path.join(root, f), 'utf8');
    assert.ok(!/\bcompliant\b|MLS PIN[- ]approved|approved by MLS PIN|office exclusive/i.test(t), f + ' never says compliant / MLS PIN approved / office exclusive');
  }
  assert.ok(/You may not post data, listing content, remarks, or photos taken from MLS PIN/.test(fs.readFileSync(path.join(root, 'public/terms.html'), 'utf8')), 'Terms bans MLS PIN data and photos');
  const app = fs.readFileSync(path.join(root, 'public/app.html'), 'utf8');
  const pinBlock = app.slice(app.indexOf('id="mlsPinWrap"'), app.indexOf('id="mlsFileWrap"'));
  assert.ok(pinBlock.indexOf('sMlsPinSoon') < pinBlock.indexOf('sMlsPinFiled') && /Safest/.test(pinBlock) && !/checked/.test(pinBlock), 'Coming Soon first, labelled Safest, nothing preselected');
  assert.ok(/Neither I nor my brokerage subscribes to MLS PIN/.test(pinBlock));
  console.log('mls filing tests ok');
})().catch(e => { console.error(e); process.exit(1); });
