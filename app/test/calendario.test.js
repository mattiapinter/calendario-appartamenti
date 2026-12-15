// Prove del calendario su un database finto in memoria (node:sqlite). Lancia con: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import worker, { applySync, collectFromKross, Kross } from '../src/worker.js';

function finto(extra = {}) {
  const db = new DatabaseSync(':memory:');
  db.exec(fs.readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  const stmt = (sql, args = []) => ({
    sql, args,
    bind: (...a) => stmt(sql, a),
    run: async () => ({ meta: { changes: Number(db.prepare(sql).run(...args).changes) } }),
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    first: async () => db.prepare(sql).get(...args) ?? null,
  });
  const DB = {
    prepare: (sql) => stmt(sql),
    // Come D1: il batch gira tutto insieme, senza pause in cui si infilano altre richieste
    batch: async (list) => { db.exec('BEGIN'); try { const out = list.map((s) => ({ results: db.prepare(s.sql).all(...s.args) })); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; } },
  };
  return { db, DB, SESSION_SECRET: 'prova', ...extra };
}
const meta = (env, key) => env.db.prepare('SELECT value FROM meta WHERE key = ?').get(key)?.value ?? null;
const pren = (id, arrival, departure) => ({ id, reservation_id: 1, room: 'tone', guest: 'Prova', arrival, departure });

test('se Kross cambia formato la sincronizzazione fallisce e non cancella le prenotazioni', async () => {
  const env = finto();
  await applySync(env, { from: '2026-10-01', to: '2028-01-01', bookings: [pren('1', '2027-01-16', '2027-01-23')], days: [] });
  const kross = { login: async () => {}, pap: async () => ({}), reservations: Kross.prototype.reservations, call: async () => ({ data: { altro: [] } }) };
  await assert.rejects(collectFromKross({}, { kross }), /formato/);
  await assert.rejects(applySync(env, { from: '2026-10-01', to: '2028-01-01', bookings: [], days: [] }), /zero prenotazioni/);
  assert.equal(env.db.prepare('SELECT count(*) n FROM bookings WHERE cancelled = 0').get().n, 1);
});

test('una prenotazione sparita da Kross viene ancora tolta', async () => {
  const env = finto();
  await applySync(env, { from: '2026-10-01', to: '2028-01-01', bookings: [pren('1', '2027-01-16', '2027-01-23'), pren('2', '2027-02-20', '2027-02-27')], days: [] });
  await new Promise((r) => setTimeout(r, 5));
  const r = await applySync(env, { from: '2026-10-01', to: '2028-01-01', bookings: [pren('1', '2027-01-16', '2027-01-23')], days: [] });
  assert.equal(r.removed, 1);
});

test('timer senza token: l errore resta scritto e il calendario lo mostra', async () => {
  const env = finto({ PIN_MATTIA: '123456' });
  let lavoro;
  await worker.scheduled({}, env, { waitUntil: (p) => { lavoro = p; } });
  await lavoro;
  assert.match(meta(env, 'last_dispatch_error'), /GH_DISPATCH_TOKEN/);
  const login = await worker.fetch(new Request('https://x/api/login', { method: 'POST', body: JSON.stringify({ pin: '123456' }) }), env);
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const { sync } = await (await worker.fetch(new Request('https://x/api/bookings', { headers: { cookie } }), env)).json();
  assert.match(sync.error, /GH_DISPATCH_TOKEN/);
});

test('50 PIN sbagliati inviati insieme: ne vengono provati al massimo 8', async () => {
  const env = finto({ PIN_MATTIA: '123456' });
  const prova = (pin) => worker.fetch(new Request('https://x/api/login', { method: 'POST', headers: { 'cf-connecting-ip': '1.2.3.4' }, body: JSON.stringify({ pin }) }), env);
  const esiti = await Promise.all(Array.from({ length: 50 }, () => prova('000000')));
  assert.ok(esiti.filter((r) => r.status === 401).length <= 8);
  assert.equal((await prova('123456')).status, 429);
});

test('PIN giusto al primo colpo: entra e non resta segnato tra i tentativi', async () => {
  const env = finto({ PIN_MATTIA: '123456' });
  const r = await worker.fetch(new Request('https://x/api/login', { method: 'POST', headers: { 'cf-connecting-ip': '5.6.7.8' }, body: JSON.stringify({ pin: '123456' }) }), env);
  assert.equal(r.status, 200);
  assert.equal(env.db.prepare('SELECT count(*) n FROM login_attempts').get().n, 0);
});
