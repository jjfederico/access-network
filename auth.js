// ── ACCESS auth — email magic-link ──────────────────────────────────────────
// A product sold to agents at any brokerage can't lean on one company's Google
// login. So sign-in is a magic link: enter your email, get a one-tap link, and
// you're in. The member record is `pm_profiles` (same shape the hub used):
// email, name, license, brokerage, status (pending/approved), socials, referral
// fields. Admin is whoever's email is set in ACCESS_ADMIN.
//
// Email delivery is pluggable: set RESEND_API_KEY for real send (one HTTPS call,
// no dependency). With no key set, the link is logged to the server console so
// the flow still works in dev/staging.

const crypto = require('crypto');
const { pmLoad, pmSave } = require('./db');
const demo = require('./lib/demo');
const costguard = require('./lib/costguard');

// ACCESS_ADMIN may hold one email or several (comma-separated) — every listed
// address is a full owner. ADMIN is the primary (first), used as the "to" for
// admin notification emails.
const ADMINS = String(process.env.ACCESS_ADMIN || '').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
const ADMIN = ADMINS[0] || '';
const FROM = process.env.ACCESS_FROM || 'AXESS <login@access.example>';
// Replies to our transactional mail (the From is a no-reply sending subdomain)
// are routed here so a member who hits "reply" reaches a real inbox.
const REPLY_TO = process.env.ACCESS_REPLY_TO || 'info@axessre.com';
const TOKEN_TTL_MS = 30 * 60 * 1000; // 30 min

const lc = s => String(s || '').toLowerCase().trim();

// Short-lived login tokens. Persisted in Postgres (pm_store key pm_authtokens)
// so a pending link SURVIVES a server restart / free-tier spin-down — otherwise
// an in-memory map would silently invalidate every outstanding link on restart.
// Falls back to an in-memory map only when there's no database (local dev).
const TOKKEY = 'pm_authtokens';
const memTokens = new Map(); // token -> { email, exp } (no-DB fallback)

// Simple per-IP rate limit for the sign-in email endpoint (anti email-bombing).
const _authRl = new Map();
function authRateOK(req) {
  const ip = req.ip || 'x';
  const now = Date.now();
  let e = _authRl.get(ip);
  if (!e || now > e.reset) { e = { c: 0, reset: now + 10 * 60 * 1000 }; _authRl.set(ip, e); }
  e.c++;
  return e.c <= 8;
}

async function putToken(token, email) {
  const exp = Date.now() + TOKEN_TTL_MS;
  try {
    const now = Date.now();
    const list = (await pmLoad(TOKKEY)) || [];
    const pruned = list.filter(t => t && t.exp > now); // drop expired
    pruned.push({ token, email, exp });
    await pmSave(TOKKEY, pruned.length > 1000 ? pruned.slice(-1000) : pruned);
  } catch (e) { memTokens.set(token, { email, exp }); }
}
// Consume a token: return { email, exp } if valid, else null. Single-use.
async function takeToken(token) {
  if (memTokens.has(token)) {
    const r = memTokens.get(token); memTokens.delete(token);
    return (r && r.exp > Date.now()) ? r : null;
  }
  try {
    const now = Date.now();
    const list = (await pmLoad(TOKKEY)) || [];
    const rec = list.find(t => t && t.token === token) || null;
    const remaining = list.filter(t => t && t.token !== token && t.exp > now);
    if (list.length !== remaining.length) await pmSave(TOKKEY, remaining);
    return (rec && rec.exp > now) ? rec : null;
  } catch (e) { return null; }
}

// CAN-SPAM-compliant footer appended to every AXESS email: brand, social links,
// physical mailing address, and a one-click unsubscribe (token = HMAC of the email).
const _APP_URL = (process.env.BASE_URL || 'https://axessre.com').replace(/\/$/, '');
function _unsubToken(email) {
  return crypto.createHmac('sha256', process.env.SESSION_SECRET || process.env.DIGEST_KEY || 'axess-unsub')
    .update(String(email || '').toLowerCase()).digest('hex').slice(0, 24);
}
// Branded HTML shell wrapped around member-facing emails: a navy AXESS header
// band over a clean white card. sendEmail() appends the standard footer beneath.
function emailShell(inner) {
  return '<div style="max-width:520px;margin:0 auto;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#2b2f36">'
    + '<div style="background:#0A3D8F;padding:22px 26px;border-radius:14px 14px 0 0">'
    + '<img src="' + _APP_URL + '/email-logo.png" width="300" height="69" alt="AXESS — A Real Estate Network" style="display:block;border:0;width:300px;height:auto;max-width:300px">'
    + '</div>'
    + '<div style="padding:26px;font-size:15px;line-height:1.6;border:1px solid #e4e7ed;border-top:none;border-radius:0 0 14px 14px">' + inner + '</div>'
    + '</div>';
}
// A navy call-to-action button for the marquee member emails (sign-in, invite).
function emailBtn(label, url) {
  return '<p style="margin:22px 0 6px"><a href="' + url + '" style="display:inline-block;background:#0A3D8F;color:#ffffff;font-weight:700;text-decoration:none;padding:12px 24px;border-radius:8px;font-size:15px">' + label + '</a></p>';
}
function emailFooter(to) {
  const u = _APP_URL + '/api/pm/unsub?e=' + encodeURIComponent(String(to || '').toLowerCase()) + '&k=' + _unsubToken(to);
  const a = 'style="color:#0A3D8F;text-decoration:none;margin-right:14px"';
  return '<div style="max-width:520px;margin:20px auto 0;padding:16px 26px 26px;border-top:1px solid #e4e7ed;font:13px/1.55 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#8a909c">'
    + '<div style="font-weight:800;letter-spacing:.16em;color:#14171d;font-size:14px">AXESS</div>'
    + '<div style="margin:8px 0"><a href="https://www.linkedin.com/company/143427047" ' + a + '>LinkedIn</a>'
    + '<a href="https://www.instagram.com/axess_re/" ' + a + '>Instagram</a>'
    + '<a href="https://www.facebook.com/profile.php?id=61593706915375" ' + a + '>Facebook</a></div>'
    + '<div style="margin:8px 0">AXESS RE LLC · 423 West Broadway, Unit 203, South Boston, MA 02127</div>'
    + '<div>You\'re receiving this as an AXESS member. <a href="' + u + '" style="color:#8a909c;text-decoration:underline">Unsubscribe from marketing emails</a>.</div>'
    + '</div>';
}
// opts.essential: sign-in links. They are never capped, so sign-in and sign-up
// behave exactly as before; everything else counts toward EMAIL_DAILY_CAP.
async function sendEmail(to, subject, html, opts) {
  // Demo mode never sends real email.
  if (demo.active()) { console.log('[AXESS demo — email suppressed]', to, '·', subject); return true; }
  // A staging copy never emails real people.
  if (process.env.STAGING || process.env.EMAIL_OFF) { console.log('[AXESS staging — email suppressed]', to, '·', subject); return true; }
  if (!(opts && opts.essential) && !costguard.emailTake()) {
    console.error('[cost] email NOT sent — daily cap (' + costguard.emailDailyCap() + ') reached:', to, '·', subject);
    return false;
  }
  html = String(html || '') + emailFooter(to);
  const key = process.env.RESEND_API_KEY;
  if (!key) { console.log('[ACCESS email — no RESEND_API_KEY, logging]\nTo:', to, '\nSubject:', subject, '\n', html); return true; }
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify(Object.assign({ from: FROM, to: [to], subject, html, reply_to: REPLY_TO },
        // opts.attachments: [{ filename, content: Buffer }] — sent base64 (Resend).
        (opts && Array.isArray(opts.attachments) && opts.attachments.length) ? { attachments: opts.attachments.map(a => ({ filename: String(a.filename || 'file'), content: Buffer.from(a.content || '').toString('base64') })) } : {}))
    });
    return r.ok;
  } catch (e) { console.error('email send failed', e); return false; }
}

async function profileFor(email) {
  const profs = await pmLoad('pm_profiles');
  return profs.find(p => p && lc(p.email) === lc(email)) || null;
}

// Turn a session email into the request-scoped user the routes expect.
async function userFor(email) {
  const e = lc(email);
  if (!e) return null;
  const p = await profileFor(e);
  const role = ADMINS.includes(e) ? 'owner' : 'member';
  // Deactivated members keep every record but lose access — the gate reads this flag.
  const deactivated = role !== 'owner' && !!(p && p.deactivated);
  const status = role === 'owner' ? 'approved' : (deactivated ? 'deactivated' : (p && p.status) || 'none');
  return { email: e, name: (p && p.name) || '', brokerage: (p && p.brokerage) || '', status, role, deactivated };
}

// Create a login token and email the one-tap sign-in link. Used by the signup
// flow so a new pending member gets their magic link immediately.
async function sendMagicLink(email, baseUrl) {
  const e = lc(email);
  if (!e || !/^[^@\s"'<>\\]+@[^@\s"'<>\\]+\.[^@\s"'<>\\]+$/.test(e)) return false;
  const token = crypto.randomBytes(24).toString('hex');
  await putToken(token, e);
  const link = (baseUrl || 'https://access-network.onrender.com') + '/auth/verify?token=' + token;
  const sent = await sendEmail(e, 'Your AXESS sign-in link',
    emailShell('<p style="margin:0 0 4px;font-size:16px">Welcome to AXESS — you’re one tap from signing in.</p>'
      + emailBtn('Sign in to AXESS', link)
      + '<p style="margin:14px 0 0;color:#8a909c;font-size:13px">This link expires in 30 minutes. If the button doesn’t work, paste this into your browser:<br><a href="' + link + '" style="color:#0A3D8F;word-break:break-all">' + link + '</a></p>'), { essential: true });
  if (!sent) console.error('[ACCESS] signup sign-in email FAILED for', e);
  return sent !== false;
}

function mount(app, baseUrl) {
  // Request a login link. Sent to any well-formed address; whether the session
  // can actually reach the app is decided at the gate (approved member / admin).
  app.post('/auth/request', async (req, res) => {
    if (!authRateOK(req)) return res.status(429).json({ ok: false, error: 'rate_limited', sent: false });
    const email = lc((req.body || {}).email);
    if (!email || !/^[^@\s"'<>\\]+@[^@\s"'<>\\]+\.[^@\s"'<>\\]+$/.test(email)) return res.status(400).json({ ok: false, error: 'bad_email' });
    const token = crypto.randomBytes(24).toString('hex');
    await putToken(token, email);
    const link = (baseUrl || 'https://axessre.com') + '/auth/verify?token=' + token;
    const sent = await sendEmail(email, 'Your AXESS sign-in link',
      emailShell('<p style="margin:0 0 4px;font-size:16px">Tap to sign in to AXESS.</p>'
        + emailBtn('Sign in', link)
        + '<p style="margin:14px 0 0;color:#8a909c;font-size:13px">This link expires in 30 minutes. If the button doesn’t work, paste this into your browser:<br><a href="' + link + '" style="color:#0A3D8F;word-break:break-all">' + link + '</a></p>'), { essential: true });
    // Don't leak whether an address exists, but DO record a real send failure so
    // a silent delivery problem is diagnosable instead of looking like success.
    if (!sent) console.error('[ACCESS] sign-in email send FAILED for', email, '(check RESEND_API_KEY / verified domain / rate limits)');
    res.json({ ok: true, sent: sent !== false });
  });

  // Consume a login link → set the session.
  app.get('/auth/verify', async (req, res) => {
    const token = String((req.query || {}).token || '');
    const rec = await takeToken(token);
    if (!rec) return res.status(401).send('Link expired — request a new one.');
    req.session.email = rec.email;
    res.redirect('/app.html');
  });

  app.get('/auth/logout', (req, res) => { req.session = null; res.redirect('/'); });
  // Alias: the app's "Sign out" link points here — clear the session and go home.
  app.get('/logout', (req, res) => { req.session = null; res.redirect('/'); });

  app.get('/api/me', async (req, res) => {
    const u = req.user;
    res.json(u ? { ok: true, email: u.email, name: u.name, role: u.role, status: u.status, brokerage: u.brokerage } : { ok: false });
  });
}

// Attach req.user from the session on every request (null when signed out).
function attachUser() {
  return async (req, res, next) => {
    try { req.user = req.session && req.session.email ? await userFor(req.session.email) : null; }
    catch (e) { req.user = null; }
    next();
  };
}

// Require a signed-in session (any status).
function ensureAuth(req, res, next) {
  if (req.user && req.user.email) return next();
  if (req.accepts('html')) return res.redirect('/');
  return res.status(401).json({ ok: false, error: 'auth' });
}

module.exports = { mount, attachUser, ensureAuth, userFor, profileFor, sendEmail, sendMagicLink, emailShell, emailBtn, ADMIN, ADMINS, lc };
