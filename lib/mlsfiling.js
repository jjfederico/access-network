'use strict';
// MLS PIN Non-MLS Listing Form helpers.
//
// MLS PIN Rule 1.0(a) makes some property types mandatory to submit to the MLS
// (single family, condos, 2–4 family, vacant lots / land). A participant may keep
// one of those off the MLS only when the seller signs MLS PIN's Non-MLS Listing
// Form and the form reaches MLS PIN within 24 hours of the listing agreement's
// effective date. AXESS fills the form in and emails it to the listing agent; the
// agent sends it to MLS PIN themselves (copying AXESS) and taps "I sent it".
// AXESS never files anything with MLS PIN and never says a listing is approved.
const fs = require('fs');
const path = require('path');

const FORM_PATH = path.join(__dirname, '..', 'assets', 'mlspin-non-mls-listing-form-2025-06-13.pdf');
const FORM_VERSION = 'Revised 6/13/2025';
const MLSPIN_EMAIL = 'support@mlspin.com';
const AXESS_COPY_EMAIL = 'info@axessre.com';
const TZ = 'America/New_York';
// What the seller agrees to when AXESS will place their e-signature on the form.
// Items 1–3 restate the form's own acknowledgments.
const SELLER_FORM_TEXT = [
  'My agent has explained the potential benefits of listing this property in the MLS run by MLS Property Information Network, Inc. (MLS PIN).',
  'By not listing it in the MLS, the property may not be seen by the more than 38,000 agents who use the MLS, and without that exposure I may not get the highest price.',
  'The decision not to list this property in the MLS is solely mine (ours). My agent’s brokerage subscribes to MLS PIN and must report every listing to MLS PIN unless the seller decides against it.',
  'I agree that AXESS may place my typed name as my electronic signature on MLS PIN’s Non-MLS Listing Form for this property, with the listing agreement dates shown above, and that my agent will send it to MLS PIN.'
];
const HOUR = 3600 * 1000;
const MAX_REMINDERS = 30;

// ── Which listings need the form ────────────────────────────────────────────
// AXESS asset types → MLS PIN Rule 1.0(a) mandatory types. Multifamily counts
// as 2–4 family unless the poster gives 5+ units (5+ is voluntary, Rule 1.0(b)).
const MANDATORY_TYPES = ['Single-family', 'Condo', 'Condo / Conversion', 'Townhouse', 'Land', 'Development site'];
function filingRequiredFor(propType, units) {
  const t = String(propType || '').trim();
  if (MANDATORY_TYPES.indexOf(t) >= 0) return true;
  if (t === 'Multifamily') {
    const n = parseInt(String(units == null ? '' : units).replace(/[^0-9]/g, ''), 10);
    return !(n >= 5);
  }
  return false;
}
// The poster's MLS PIN choice. 'filed' = keep it off the MLS with the Non-MLS form.
const PIN_CHOICES = ['coming_soon', 'filed', 'not_participant', 'not_required'];
const PIN_LABELS = {
  coming_soon: 'Entered in MLS PIN as Coming Soon',
  filed: 'Kept off the MLS — seller signs MLS PIN’s Non-MLS Listing Form',
  not_participant: 'Neither the agent nor their brokerage subscribes to MLS PIN',
  not_required: 'MLS PIN filing not required for this property type'
};

// ── Business-day calendar: federal holidays + Patriots' Day ──────────────────
const pad = n => (n < 10 ? '0' : '') + n;
const ymd = (y, m, d) => y + '-' + pad(m) + '-' + pad(d);
function nthWeekday(y, m, wd, n) { // n-th weekday (0=Sun) of month m (1-12)
  const first = new Date(Date.UTC(y, m - 1, 1)).getUTCDay();
  return 1 + ((wd - first + 7) % 7) + (n - 1) * 7;
}
function lastWeekday(y, m, wd) {
  const last = new Date(Date.UTC(y, m, 0));
  return last.getUTCDate() - ((last.getUTCDay() - wd + 7) % 7);
}
function observed(y, m, d) { // Saturday → Friday, Sunday → Monday
  const dt = new Date(Date.UTC(y, m - 1, d)), wd = dt.getUTCDay();
  if (wd === 6) dt.setUTCDate(d - 1); else if (wd === 0) dt.setUTCDate(d + 1);
  return ymd(dt.getUTCFullYear(), dt.getUTCMonth() + 1, dt.getUTCDate());
}
const _hol = {};
function holidays(y) {
  if (_hol[y]) return _hol[y];
  const h = {};
  // Fixed-date holidays count on the day itself and on the observed weekday.
  [[1, 1, 'New Year’s Day'], [6, 19, 'Juneteenth'], [7, 4, 'Independence Day'], [11, 11, 'Veterans Day'], [12, 25, 'Christmas Day']]
    .forEach(([m, d, n]) => { h[ymd(y, m, d)] = n; h[observed(y, m, d)] = n; });
  h[ymd(y, 1, nthWeekday(y, 1, 1, 3))] = 'Martin Luther King Jr. Day';
  h[ymd(y, 2, nthWeekday(y, 2, 1, 3))] = 'Presidents’ Day';
  h[ymd(y, 4, nthWeekday(y, 4, 1, 3))] = 'Patriots’ Day';
  h[ymd(y, 5, lastWeekday(y, 5, 1))] = 'Memorial Day';
  h[ymd(y, 9, nthWeekday(y, 9, 1, 1))] = 'Labor Day';
  h[ymd(y, 10, nthWeekday(y, 10, 1, 2))] = 'Columbus Day';
  h[ymd(y, 11, nthWeekday(y, 11, 4, 4))] = 'Thanksgiving';
  // New Year's Day of next year observed on Dec 31 when Jan 1 is a Saturday.
  const ny = observed(y + 1, 1, 1); if (ny.slice(0, 4) === String(y)) h[ny] = 'New Year’s Day';
  return (_hol[y] = h);
}
const holidayName = d => holidays(+String(d).slice(0, 4))[d] || '';
function addDays(d, n) {
  const dt = new Date(String(d) + 'T12:00:00Z'); dt.setUTCDate(dt.getUTCDate() + n);
  return dt.toISOString().slice(0, 10);
}
const isYmd = s => /^\d{4}-\d{2}-\d{2}$/.test(String(s || '')) && !isNaN(new Date(s + 'T12:00:00Z'));
// Filing deadline (a date): the day after the agreement's start date, moved past
// any federal holiday or Patriots' Day.
function dueDate(start) {
  if (!isYmd(start)) return '';
  let d = addDays(start, 1);
  while (holidayName(d)) d = addDays(d, 1);
  return d;
}
// 11:59:59 PM Eastern on a date, as a Date.
function tzOffsetMin(at) {
  const p = {}; new Intl.DateTimeFormat('en-US', { timeZone: TZ, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' })
    .formatToParts(at).forEach(x => { p[x.type] = x.value; });
  const asUtc = Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second);
  return (asUtc - at.getTime()) / 60000;
}
function etEndOfDay(d) {
  if (!isYmd(d)) return null;
  const guess = new Date(d + 'T23:59:59Z');
  return new Date(guess.getTime() - tzOffsetMin(guess) * 60000);
}
const usDate = d => (isYmd(d) ? (d.slice(5, 7) + '/' + d.slice(8, 10) + '/' + d.slice(0, 4)) : '');
function todayEt(now) {
  const p = {}; new Intl.DateTimeFormat('en-US', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(now || new Date()).forEach(x => { p[x.type] = x.value; });
  return p.year + '-' + p.month + '-' + p.day;
}

// ── Reminders ───────────────────────────────────────────────────────────────
// The form email itself is the first reminder. Then 3 hours, 12 hours, and once a
// day until the agent taps "I sent it".
function reminderOffset(i) { return i === 0 ? 3 * HOUR : i === 1 ? 12 * HOUR : (i - 1) * 24 * HOUR; }
function reminderDue(f, now) {
  if (!f || !f.required || f.agentSentAt || !f.formEmailedAt) return false;
  const n = (f.reminders || []).length;
  if (n >= MAX_REMINDERS) return false;
  return (now || new Date()).getTime() >= new Date(f.formEmailedAt).getTime() + reminderOffset(n);
}
function isLate(f, now) {
  return !!(f && f.required && !f.agentSentAt && f.dueAt && (now || new Date()) > new Date(f.dueAt));
}
// Still waiting on the agent: the listing stays hidden from other members.
function filingPending(l) {
  const f = l && l.mlsFiling;
  return !!(f && f.required && !f.agentSentAt);
}

// ── The form ────────────────────────────────────────────────────────────────
// d: { address, officeId, agentId, brokerage, agentName, start, end,
//      owners: [{ name, signedAt, consentId }] } — an owner with signedAt gets an
// e-signature line; one without is left for a wet or e-signature.
async function fillForm(d) {
  const { PDFDocument, StandardFonts, rgb } = require('pdf-lib');
  const pdf = await PDFDocument.load(fs.readFileSync(FORM_PATH));
  const form = pdf.getForm();
  const font = await pdf.embedFont(StandardFonts.Helvetica);
  const set = (name, v) => { try { const f = form.getTextField(name); f.setText(String(v || '').slice(0, 200)); f.updateAppearances(font); } catch (e) { /* field missing */ } };
  set('Street', d.address);
  set('Office ID', d.officeId);
  set('Agent ID', d.agentId);
  set('Brokerage Firm Name', d.brokerage);
  set('Agent Name', d.agentName);
  set('Contract Start Date', usDate(d.start));
  set('Contract End Date', usDate(d.end));
  const page = pdf.getPages()[0];
  const owners = (d.owners || []).slice(0, 2);
  const slots = [
    { name: 'Names of OwnersSellers Please Print', date: 'Date', sig: [41, 104, 182] },
    { name: 'Names of OwnersSellers Please Print_2', date: 'Date_2', sig: [302, 104, 193] }
  ];
  const audit = [];
  owners.forEach((o, i) => {
    if (!o || !o.name) return;
    const s = slots[i];
    set(s.name, o.name);
    if (o.signedAt) {
      const when = new Date(o.signedAt);
      set(s.date, usDate(todayEt(when)));
      const txt = '/s/ ' + String(o.name).slice(0, 40);
      let size = 11; while (size > 6 && font.widthOfTextAtSize(txt, size) > s.sig[2]) size -= 0.5;
      page.drawText(txt, { x: s.sig[0], y: s.sig[1], size, font, color: rgb(0.05, 0.1, 0.35) });
      audit.push(o.name + ' e-signed ' + when.toLocaleString('en-US', { timeZone: TZ }) + ' ET' + (o.consentId ? ' (AXESS record ' + o.consentId + ')' : ''));
    }
  });
  const foot = audit.length ? 'Electronic signature recorded by AXESS RE LLC: ' + audit.join('; ') + '.' : '';
  if (foot) {
    const small = 7; const words = foot.split(' '); let line = '', y = 70; const lines = [];
    words.forEach(w => { const t = line ? line + ' ' + w : w; if (font.widthOfTextAtSize(t, small) > 530) { lines.push(line); line = w; } else line = t; });
    if (line) lines.push(line);
    lines.slice(0, 4).forEach(l => { page.drawText(l, { x: 40, y, size: small, font, color: rgb(0.3, 0.3, 0.3) }); y -= 9; });
  }
  return Buffer.from(await pdf.save());
}

module.exports = {
  SELLER_FORM_TEXT, FORM_PATH, FORM_VERSION, MLSPIN_EMAIL, AXESS_COPY_EMAIL, MANDATORY_TYPES, PIN_CHOICES, PIN_LABELS, MAX_REMINDERS,
  filingRequiredFor, holidays, holidayName, dueDate, etEndOfDay, usDate, todayEt, isYmd, addDays,
  reminderOffset, reminderDue, isLate, filingPending, fillForm
};
