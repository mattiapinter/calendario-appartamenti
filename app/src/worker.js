// Calendario Appartamenti Brigadoi
// Cloudflare Worker: sincronizza Krossbooking ogni 3 ore in D1 e serve il calendario protetto da PIN.

// ─── CONFIGURAZIONE ──────────────────────────────────────────────
const ROOMS = [
  { key: 'mattia', kross: 'casa mattia', rt: 2, oldApt: 1, name: 'Casa Mattia', short: 'Bilo', place: 'Sardegna' },
  { key: 'marika', kross: 'casa marika', rt: 3, oldApt: 2, name: 'Casa Marika', short: 'Trilo', place: 'Sardegna' },
  { key: 'tone',   kross: 'casa tone',   rt: 1, oldApt: 3, name: 'Casa Tone',   short: '', place: 'Predazzo' },
];
const ROLES = {
  mattia:   { label: 'Mattia',   rooms: ['mattia', 'marika', 'tone'], quote: true,  money: true,  admin: true },
  genitori: { label: 'Genitori', rooms: ['mattia', 'marika', 'tone'], quote: true,  money: true,  admin: false },
  sardegna: { label: 'Sardegna', rooms: ['mattia', 'marika'],         quote: false, money: false, admin: false },
};
const SESSION_DAYS = 180;
const SYNC_PAST_DAYS = 60;      // prenotazioni da 60 giorni fa...
const SYNC_FUTURE_DAYS = 550;   // ...a circa 18 mesi avanti
const STANDARD_RATE_ID = '1';   // tariffa "Standard" (Dirette = Standard +0%)

// Vecchio Supabase (solo per l'import una tantum dei campi manuali). Chiave anon gia pubblica nel vecchio repo.
const OLD_SUPABASE_URL = 'https://qhffvoiomgswhsgjwgje.supabase.co';
const OLD_SUPABASE_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InFoZmZ2b2lvbWdzd2hzZ2p3Z2plIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzgxODI2NTEsImV4cCI6MjA5Mzc1ODY1MX0.0pwNWZfp034I4B2_P5tQk9usQ5IMYhEQWdcYaI2nYrI';

// ─── UTILS ───────────────────────────────────────────────────────
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const isoDay = (d) => d.toISOString().slice(0, 10);
const addDays = (s, n) => { const d = new Date(s + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return isoDay(d); };
const todayRome = () => new Date().toLocaleDateString('sv-SE', { timeZone: 'Europe/Rome' });
const nowIso = () => new Date().toISOString();
const isDate = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s);

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra },
  });
}
const err = (status, message) => json({ error: message }, status);

function roomFromKross(text) {
  const t = String(text || '').toLowerCase();
  return ROOMS.filter((r) => t.includes(r.kross)).map((r) => r.key);
}

// Codice 2FA (TOTP, come Google Authenticator) dal segreto base32 mostrato da Kross
export async function totp(secretB32, time = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(secretB32).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const c of clean) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const bytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const counter = Math.floor(time / 1000 / 30);
  const msg = new Uint8Array(8);
  for (let i = 7, c = counter; i >= 0; i--, c = Math.floor(c / 256)) msg[i] = c & 0xff;
  const key = await crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1e6).padStart(6, '0');
}

// ─── KROSSBOOKING CLIENT ─────────────────────────────────────────
// Usa la stessa API (v6) del pannello web, con un utente dedicato senza 2FA.
export class Kross {
  constructor(env) {
    this.hotel = (env.KROSS_HOTEL_ID || 'appartamentibrigadoi').toLowerCase();
    this.user = env.KROSS_USER;
    this.pass = env.KROSS_PASS;
    this.totpSecret = env.KROSS_TOTP_SECRET || '';
    this.debug = !!env.KROSS_DEBUG;
    this.origin = env.KROSS_ORIGIN || `https://${this.hotel}.krossbooking.com`; // KROSS_ORIGIN solo per test locali
    this.base = `${this.origin}/api/v6`;
    this.cookies = new Map();
    this.sec = '';
    this.appVersion = '';
  }

  keepCookies(res) {
    const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const c of list) {
      const kv = c.split(';')[0];
      const i = kv.indexOf('=');
      if (i > 0) this.cookies.set(kv.slice(0, i).trim(), kv.slice(i + 1));
    }
  }

  cookieHeader() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  // Firma richiesta come fa il pannello: sha256(sec|metodo|giorno|D383g)
  async signed(method) {
    const ts = nowIso();
    const token = await sha256(`${this.sec}|${method.toLowerCase()}|${ts.slice(0, 10)}|D383g`);
    return { 'K-Hid': this.hotel, 'K-Token': token, 'K-Timestamp': ts };
  }

  async call(path, body, method = 'POST') {
    const headers = {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'K-Sys': 'KROSS',
      Origin: this.origin,
      Referer: `${this.origin}/rct/v3/dashboard`,
      'User-Agent': 'Mozilla/5.0 (calendario-appartamenti sync)',
      ...(await this.signed(method)),
    };
    if (this.appVersion) headers['app-version'] = this.appVersion;
    const ck = this.cookieHeader();
    if (ck) headers.Cookie = ck;
    const res = await fetch(this.base + path, {
      method,
      headers,
      body: method === 'GET' ? undefined : JSON.stringify(body || {}),
      redirect: 'manual',
    });
    this.keepCookies(res);
    let data = null;
    try { data = await res.json(); } catch { /* risposta non JSON */ }
    if (!res.ok || (data && data.error_code)) {
      const msg = (data && (data.error_message || data.message)) || `HTTP ${res.status}`;
      const extra = data && data.validation ? ` (${[].concat(data.validation).join(', ')})` : '';
      throw new Error(`Kross ${path}: ${msg}${extra}`);
    }
    return data;
  }

  async login() {
    if (!this.user || !this.pass) throw new Error('Mancano i segreti KROSS_USER / KROSS_PASS');
    // Pagina di login: cookie iniziali e versione app
    try {
      const page = await fetch(`${this.origin}/rct/login`, { headers: { 'User-Agent': 'Mozilla/5.0' } });
      this.keepCookies(page);
      const html = await page.text();
      const m = html.match(/<meta[^>]+name=["']app-version["'][^>]+content=["']([^"']*)["']/i);
      if (m) this.appVersion = m[1];
    } catch { /* non bloccante */ }
    const creds = { hotel_id: this.hotel, username: this.user, password: this.pass };
    const res = await this.call('/auth/login', creds);
    let data = (res && res.data) || res || {};
    if (data['2fa']) {
      // 2FA con Google Authenticator: il codice lo calcoliamo dal segreto KROSS_TOTP_SECRET
      if (!this.totpSecret) throw new Error('Kross chiede il codice 2FA: manca il segreto KROSS_TOTP_SECRET');
      const devices = Array.isArray(data.devices) ? data.devices : [];
      if (this.debug) {
        const raw = String(this.totpSecret);
        console.log('Segreto TOTP:', JSON.stringify({ lunghezza: raw.length, spazi: /\s/.test(raw), minuscole: /[a-z]/.test(raw), cifre_0189: /[0189]/.test(raw), altri: /[^A-Za-z0-9\s=]/.test(raw), valido_base32: raw.toUpperCase().replace(/[\s=]/g, '').replace(/[A-Z2-7]/g, '').length === 0 }));
      }
      if (this.debug) console.log('2FA Kross:', JSON.stringify({ keys: Object.keys(data).sort(), devices: devices.map((d) => ({ keys: Object.keys(d || {}).sort(), type: d && d['2fa_type'] })) }));
      const candidates = [
        ...devices.filter((d) => d && ['google', 'app'].includes(d['2fa_type'])),
        { '2fa_type': 'google' },
      ];
      let lastErr = null;
      for (const dev of candidates) {
        try {
          const res2 = await this.call('/auth/login', {
            ...dev, ...creds, '2fa_type': dev['2fa_type'], '2fa_code': await totp(this.totpSecret), '2fa_trust': true,
          });
          data = (res2 && res2.data) || res2 || {};
          lastErr = null;
          break;
        } catch (e) { lastErr = e; if (this.debug) console.log(`2FA tipo ${dev['2fa_type']}: ${e.message}`); }
      }
      if (lastErr) throw lastErr;
      if (data['2fa']) throw new Error('Kross ha rifiutato il codice 2FA: controlla KROSS_TOTP_SECRET');
    }
    this.sec = data.sec || '';
    // Solo nomi e tipi dei flag (niente dati personali), utile per capire blocchi di Kross
    this.loginInfo = {
      keys: Object.keys(data).sort(),
      force: data.force == null ? null : (typeof data.force === 'object' ? data.force : String(data.force)),
      expire: data.expire ?? null,
      wizard: data.wizard ?? null,
      first_url: data.first_url ?? null,
    };
    return data;
  }

  async reservations(from, to) {
    const columns = [
      'id_reservation', 'cod_reservation', 'label_reservation', 'arrival', 'departure', 'nights', 'rooms',
      'n_beds', 'tel', 'email', 'country', 'cod_channel', 'cod_reservation_status', 'date_cancelation',
      'date_reservation', 'last_update', 'tot_charge', 'note',
    ];
    const rows = [];
    for (let offset = 0, page = 0; page < 30; page++) {
      const res = await this.call(`/reservations?offset=${offset}&limit=200`, {
        id_property: 1, date_from: from, date_to: to, q: '', columns,
      });
      const rd = (res && res.data && res.data.rdata) || {};
      const batch = rd.rows || [];
      rows.push(...batch);
      if (!rd.has_next_page || batch.length === 0) break;
      offset += batch.length;
    }
    return rows;
  }

  // Prezzi e disponibilita giornalieri (tariffe & disponibilita del channel manager)
  async pap(from, to) {
    const res = await this.call('/channel-manager/pap', {
      id_property: 1, from, to, id_room_types: ROOMS.map((r) => r.rt),
    });
    return (res && res.data) || {};
  }
}

// ─── SYNC ────────────────────────────────────────────────────────
async function setMeta(env, obj) {
  const stmts = Object.entries(obj).map(([k, v]) =>
    env.DB.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .bind(k, v == null ? null : String(v)));
  if (stmts.length) await env.DB.batch(stmts);
}

async function getMeta(env) {
  const { results } = await env.DB.prepare('SELECT key, value FROM meta').all();
  return Object.fromEntries(results.map((r) => [r.key, r.value]));
}

async function runBatches(env, stmts, size = 80) {
  for (let i = 0; i < stmts.length; i += size) await env.DB.batch(stmts.slice(i, i + size));
}

// Kross blocca le richieste che partono dai Worker Cloudflare (HTTP 403).
// Quindi la lettura da Kross gira fuori da Cloudflare (GitHub Actions, sync-runner.mjs)
// e manda i dati gia ridotti al Worker su /api/ingest. collectFromKross gira anche in Node.
export async function collectFromKross(env, { kross } = {}) {
  const today = todayRome();
  const from = addDays(today, -SYNC_PAST_DAYS);
  const to = addDays(today, SYNC_FUTURE_DAYS);
  const k = kross || new Kross(env);
  await k.login();
  if (env.KROSS_DEBUG) console.log('Login Kross:', JSON.stringify(k.loginInfo));

  const bookings = [];
  for (const r of await k.reservations(from, to)) {
    const rooms = roomFromKross(r.rooms);
    if (!rooms.length || !isDate(String(r.arrival).slice(0, 10))) continue;
    const statusName = (r.cod_reservation_status && r.cod_reservation_status.name_reservation_status) || '';
    const ch = r.cod_channel || {};
    for (const room of rooms) {
      bookings.push({
        id: `${r.id_reservation}-${room}`, reservation_id: r.id_reservation, code: r.cod_reservation || null, room,
        guest: r.label_reservation || null, arrival: String(r.arrival).slice(0, 10), departure: String(r.departure).slice(0, 10),
        nights: r.nights ?? null, guests: r.n_beds ?? null, phone: r.tel || null, email: r.email || null,
        country: typeof r.country === 'object' ? null : (r.country || null),
        channel: ch.channel || null, channel_code: ch.cod_channel || null, status: statusName || null,
        cancelled: /cancell|annull/i.test(statusName) || !!r.date_cancelation ? 1 : 0,
        cancelled_at: r.date_cancelation || null, total: r.tot_charge != null ? Number(r.tot_charge) : null,
        kross_note: r.note || null, booked_at: r.date_reservation || null, kross_updated: r.last_update || null,
      });
    }
  }

  const days = [];
  let warning = '';
  try {
  for (let a = today; a < to; a = addDays(a, 61)) {
    const b = addDays(a, 60) < to ? addDays(a, 60) : to;
    const d = await k.pap(a, b);
    for (const room of ROOMS) {
      const byDate = {};
      for (const av of (d.AVA && d.AVA[room.rt]) || []) {
        byDate[av.date] = { free: av.free_real ?? av.free ?? null, closed: av.closed || av.stop_sell ? 1 : 0 };
      }
      const rates = (d.PR && d.PR[room.rt] && d.PR[room.rt][STANDARD_RATE_ID]) || {};
      const groups = Object.values(rates);
      const g = groups.find((x) => (x.cod_channels || []).includes('BE')) || groups[0];
      for (const [date, p] of Object.entries((g && g.dates) || {})) {
        byDate[date] = { ...(byDate[date] || {}), price: p.calc_price ?? p.price ?? null, min: p.minimum_stay ?? null, closedRate: p.closed ? 1 : 0 };
      }
      for (const [date, v] of Object.entries(byDate)) {
        days.push({ room: room.key, date, price: v.price ?? null, min_stay: v.min ?? null, free: v.free ?? null, closed: (v.closed || v.closedRate) ? 1 : 0 });
      }
    }
  }
  } catch (e) {
    // Le prenotazioni arrivano lo stesso; i prezzi restano quelli dell'ultimo giro riuscito
    days.length = 0;
    warning = `Prezzi non aggiornati: ${e.message}`;
  }
  return { from, to, bookings, days, warning };
}

export async function applySync(env, payload) {
  const started = nowIso();
  const { from, to, bookings = [], days = [], warning = '' } = payload || {};
  if (!isDate(from) || !isDate(to)) throw new Error('Payload non valido');
  const stmts = bookings.filter((b) => ROOMS.some((r) => r.key === b.room) && isDate(b.arrival)).map((b) =>
    env.DB.prepare(`
      INSERT INTO bookings (id, reservation_id, code, room, guest, arrival, departure, nights, guests, phone, email,
        country, channel, channel_code, status, cancelled, cancelled_at, total, kross_note, booked_at, kross_updated,
        first_seen, last_seen)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET
        code=excluded.code, room=excluded.room, guest=excluded.guest, arrival=excluded.arrival,
        departure=excluded.departure, nights=excluded.nights, guests=excluded.guests, phone=excluded.phone,
        email=excluded.email, country=excluded.country, channel=excluded.channel, channel_code=excluded.channel_code,
        status=excluded.status, cancelled=excluded.cancelled, cancelled_at=excluded.cancelled_at, total=excluded.total,
        kross_note=excluded.kross_note, booked_at=excluded.booked_at, kross_updated=excluded.kross_updated,
        last_seen=excluded.last_seen`).bind(
      String(b.id), b.reservation_id ?? 0, b.code ?? null, b.room, b.guest ?? null, b.arrival, b.departure,
      b.nights ?? null, b.guests ?? null, b.phone ?? null, b.email ?? null, b.country ?? null, b.channel ?? null,
      b.channel_code ?? null, b.status ?? null, b.cancelled ? 1 : 0, b.cancelled_at ?? null, b.total ?? null,
      b.kross_note ?? null, b.booked_at ?? null, b.kross_updated ?? null, started, started));
  await runBatches(env, stmts);
  // Prenotazioni che non arrivano piu da Kross (nella finestra sincronizzata): le tolgo dal calendario
  const gone = await env.DB.prepare(`
    UPDATE bookings SET cancelled = 1, status = COALESCE(status, '') || ' (non piu presente su Kross)'
    WHERE last_seen < ? AND arrival >= ? AND arrival <= ? AND cancelled = 0`).bind(started, from, to).run();
  const dayStmts = days.filter((d) => ROOMS.some((r) => r.key === d.room) && isDate(d.date)).map((d) =>
    env.DB.prepare(`
      INSERT INTO days (room, date, price, min_stay, free, closed) VALUES (?,?,?,?,?,?)
      ON CONFLICT(room, date) DO UPDATE SET price=excluded.price, min_stay=excluded.min_stay,
        free=excluded.free, closed=excluded.closed`).bind(
      d.room, d.date, d.price ?? null, d.min_stay ?? null, d.free ?? null, d.closed ? 1 : 0));
  await runBatches(env, dayStmts);
  const summary = { bookings: stmts.length, removed: gone.meta ? gone.meta.changes : 0, days: dayStmts.length };
  await setMeta(env, { last_sync_ok: nowIso(), last_sync_error: warning ? `${nowIso()} ${String(warning).slice(0, 300)}` : '', last_sync_summary: JSON.stringify(summary) });
  return { ok: true, ...summary, warning };
}

// Tentativo diretto dal Worker (funziona solo se Kross non blocca Cloudflare)
export async function sync(env, opts = {}) {
  try {
    return await applySync(env, await collectFromKross(env, opts));
  } catch (e) {
    await setMeta(env, { last_sync_error: `${nowIso()} ${e.message}` });
    return { ok: false, error: e.message };
  }
}

async function apiIngest(env, request) {
  const auth = request.headers.get('authorization') || '';
  if (!env.INGEST_TOKEN || auth !== `Bearer ${env.INGEST_TOKEN}`) return err(401, 'Token non valido');
  const body = await request.json().catch(() => null);
  if (body && body.error) {
    await setMeta(env, { last_sync_error: `${nowIso()} ${String(body.error).slice(0, 300)}` });
    return json({ ok: true, recorded: 'error' });
  }
  try { return json(await applySync(env, body)); } catch (e) {
    await setMeta(env, { last_sync_error: `${nowIso()} ${e.message}` });
    return err(400, e.message);
  }
}

// ─── SESSIONI E PIN ──────────────────────────────────────────────
async function hmac(env, msg) {
  if (!env.SESSION_SECRET) throw new Error('Manca il segreto SESSION_SECRET');
  const key = await crypto.subtle.importKey('raw', enc.encode(env.SESSION_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}

async function makeSession(env, role) {
  const payload = btoa(JSON.stringify({ r: role, exp: Date.now() + SESSION_DAYS * 864e5 }));
  return `${payload}.${await hmac(env, payload)}`;
}

async function readSession(env, request) {
  const c = request.headers.get('cookie') || '';
  const m = c.match(/(?:^|;\s*)cal_sess=([^;]+)/);
  if (!m) return null;
  const [payload, sig] = decodeURIComponent(m[1]).split('.');
  if (!payload || !sig || sig !== (await hmac(env, payload))) return null;
  try {
    const s = JSON.parse(atob(payload));
    if (!ROLES[s.r] || s.exp < Date.now()) return null;
    return { role: s.r, ...ROLES[s.r] };
  } catch { return null; }
}

const sessionCookie = (value, maxAge) =>
  `cal_sess=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

function roleForPin(env, pin) {
  const map = { mattia: env.PIN_MATTIA, genitori: env.PIN_GENITORI, sardegna: env.PIN_SARDEGNA };
  for (const [role, p] of Object.entries(map)) if (p && String(p) === String(pin)) return role;
  return null;
}

// ─── API ─────────────────────────────────────────────────────────
async function apiLogin(env, request) {
  const ip = request.headers.get('cf-connecting-ip') || 'local';
  const since = Date.now() - 15 * 60e3;
  const { count } = await env.DB.prepare('SELECT COUNT(*) AS count FROM login_attempts WHERE ip = ? AND ts > ?').bind(ip, since).first();
  if (count >= 8) return err(429, 'Troppi tentativi. Riprova tra 15 minuti.');
  const { pin } = await request.json().catch(() => ({}));
  const role = roleForPin(env, String(pin || '').trim());
  if (!role) {
    await env.DB.batch([
      env.DB.prepare('INSERT INTO login_attempts (ip, ts) VALUES (?, ?)').bind(ip, Date.now()),
      env.DB.prepare('DELETE FROM login_attempts WHERE ts < ?').bind(Date.now() - 864e5),
    ]);
    return err(401, 'PIN non valido');
  }
  const token = await makeSession(env, role);
  return json(publicMe(role), 200, { 'set-cookie': sessionCookie(token, SESSION_DAYS * 86400) });
}

function publicMe(role) {
  const r = ROLES[role];
  return {
    role, label: r.label, quote: r.quote, money: r.money, admin: r.admin,
    rooms: ROOMS.filter((x) => r.rooms.includes(x.key)).map(({ key, name, short, place }) => ({ key, name, short, place })),
  };
}

async function apiBookings(env, s) {
  const marks = s.rooms.map(() => '?').join(',');
  const { results } = await env.DB.prepare(`
    SELECT b.*, e.lenzuola, e.notes, e.phone AS phone_manual, e.guests AS guests_manual, e.updated_at AS extras_updated
    FROM bookings b LEFT JOIN extras e ON e.booking_id = b.id
    WHERE b.cancelled = 0 AND b.room IN (${marks}) AND b.departure >= ?
    ORDER BY b.arrival`).bind(...s.rooms, addDays(todayRome(), -400)).all();
  const bookings = results.map((b) => {
    const out = {
      id: b.id, room: b.room, guest: b.guest, arrival: b.arrival, departure: b.departure,
      nights: b.nights, guests: b.guests_manual ?? b.guests, phone: b.phone_manual || b.phone,
      channel: b.channel, status: b.status, lenzuola: !!b.lenzuola, notes: b.notes || '',
      code: b.code, country: b.country,
    };
    if (s.money) Object.assign(out, { email: b.email, total: b.total, kross_note: b.kross_note, booked_at: b.booked_at });
    return out;
  });
  const meta = await getMeta(env);
  return json({ bookings, sync: { ok: meta.last_sync_ok || null, error: meta.last_sync_error || '', summary: meta.last_sync_summary || null } });
}

async function apiExtras(env, s, request) {
  const body = await request.json().catch(() => ({}));
  const b = await env.DB.prepare('SELECT id, room FROM bookings WHERE id = ?').bind(String(body.id || '')).first();
  if (!b || !s.rooms.includes(b.room)) return err(404, 'Prenotazione non trovata');
  const phone = body.phone != null ? String(body.phone).trim().slice(0, 40) : null;
  const guests = body.guests != null && body.guests !== '' ? Math.max(0, Math.min(30, parseInt(body.guests, 10) || 0)) || null : null;
  await env.DB.prepare(`
    INSERT INTO extras (booking_id, lenzuola, notes, phone, guests, updated_at, updated_by) VALUES (?,?,?,?,?,?,?)
    ON CONFLICT(booking_id) DO UPDATE SET lenzuola=excluded.lenzuola, notes=excluded.notes, phone=excluded.phone,
      guests=excluded.guests, updated_at=excluded.updated_at, updated_by=excluded.updated_by`).bind(
    b.id, body.lenzuola ? 1 : 0, String(body.notes || '').slice(0, 2000), phone || null, guests, nowIso(), s.role).run();
  return json({ ok: true });
}

async function apiQuote(env, s, url) {
  if (!s.quote) return err(403, 'Non autorizzato');
  const room = url.searchParams.get('room');
  const from = url.searchParams.get('from');
  const to = url.searchParams.get('to');
  if (!s.rooms.includes(room)) return err(400, 'Appartamento non valido');
  if (!isDate(from) || !isDate(to) || to <= from) return err(400, 'Date non valide');
  const nights = Math.round((Date.parse(to) - Date.parse(from)) / 864e5);
  if (nights > 90) return err(400, 'Massimo 90 notti');

  const { results: days } = await env.DB.prepare('SELECT * FROM days WHERE room = ? AND date >= ? AND date < ? ORDER BY date')
    .bind(room, from, to).all();
  const byDate = Object.fromEntries(days.map((d) => [d.date, d]));
  const { results: conflicts } = await env.DB.prepare(`
    SELECT guest, arrival, departure, channel FROM bookings
    WHERE room = ? AND cancelled = 0 AND arrival < ? AND departure > ? ORDER BY arrival`).bind(room, to, from).all();

  const perNight = [];
  const missing = [];
  const closed = [];
  let base = 0;
  for (let d = from; d < to; d = addDays(d, 1)) {
    const x = byDate[d];
    if (!x || x.price == null) { missing.push(d); perNight.push({ date: d, price: null }); continue; }
    if (x.free === 0 || x.closed) closed.push(d);
    base += Number(x.price);
    perNight.push({ date: d, price: Number(x.price) });
  }
  const minStay = byDate[from] && byDate[from].min_stay ? Number(byDate[from].min_stay) : null;
  const cleaning = Number(env.CLEANING_FEE ?? 50);
  const mBooking = Number(env.MARKUP_BOOKING ?? 0.20);
  const mAirbnb = Number(env.MARKUP_AIRBNB ?? 0.15);
  const round = (n) => Math.round(n);
  const available = conflicts.length === 0 && closed.length === 0;
  return json({
    room, from, to, nights, available, conflicts, closed, missing,
    minStay, minStayOk: minStay == null || nights >= minStay,
    perNight,
    prices: missing.length ? null : {
      base: round(base),
      cleaning,
      direct: round(base) + cleaning,
      booking: round(base * (1 + mBooking)) + cleaning,
      airbnb: round(base * (1 + mAirbnb)) + cleaning,
      markups: { booking: mBooking, airbnb: mAirbnb },
    },
    note: 'Tassa di soggiorno esclusa',
  });
}

async function apiImportExtras(env) {
  const res = await fetch(`${OLD_SUPABASE_URL}/rest/v1/booking_extras?select=*`, {
    headers: { apikey: OLD_SUPABASE_KEY, Authorization: `Bearer ${OLD_SUPABASE_KEY}` },
  });
  if (!res.ok) return err(502, `Supabase: HTTP ${res.status}`);
  const rows = await res.json();
  let imported = 0;
  const skipped = [];
  for (const r of rows) {
    const m = String(r.uid || '').match(/^(\d+)-(\d{4}-\d{2}-\d{2})-(\d{4}-\d{2}-\d{2})$/);
    const room = m && ROOMS.find((x) => x.oldApt === Number(m[1]));
    if (!room) { skipped.push(r.uid); continue; }
    const b = await env.DB.prepare('SELECT id FROM bookings WHERE room = ? AND arrival = ? AND departure = ? ORDER BY cancelled LIMIT 1')
      .bind(room.key, m[2], m[3]).first();
    if (!b) { skipped.push(r.uid); continue; }
    const r2 = await env.DB.prepare(`
      INSERT INTO extras (booking_id, lenzuola, notes, phone, guests, updated_at, updated_by)
      VALUES (?,?,?,?,?,?, 'import-supabase') ON CONFLICT(booking_id) DO NOTHING`).bind(
      b.id, r.lenzuola ? 1 : 0, r.notes || '', r.phone || null, r.guests ?? null, r.updated_at || nowIso()).run();
    if (r2.meta && r2.meta.changes) imported++;
  }
  return json({ ok: true, total: rows.length, imported, skipped });
}

async function handleApi(request, env, url) {
  const path = url.pathname;
  if (path === '/api/login' && request.method === 'POST') return apiLogin(env, request);
  if (path === '/api/ingest' && request.method === 'POST') return apiIngest(env, request);
  if (path === '/api/logout' && request.method === 'POST') return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });

  const s = await readSession(env, request);
  if (!s) return err(401, 'Accesso richiesto');
  if (path === '/api/me') return json(publicMe(s.role));
  if (path === '/api/bookings') return apiBookings(env, s);
  if (path === '/api/extras' && request.method === 'POST') return apiExtras(env, s, request);
  if (path === '/api/quote') return apiQuote(env, s, url);
  if (path === '/api/sync' && request.method === 'POST') {
    if (!s.admin) return err(403, 'Non autorizzato');
    return json(await sync(env));
  }
  if (path === '/api/admin/import-extras' && request.method === 'POST') {
    if (!s.admin) return err(403, 'Non autorizzato');
    return apiImportExtras(env);
  }
  return err(404, 'Non trovato');
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      try { return await handleApi(request, env, url); } catch (e) { return err(500, e.message); }
    }
    return env.ASSETS.fetch(request);
  },
};
