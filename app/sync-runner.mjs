// Legge Krossbooking e manda i dati al calendario su Cloudflare.
// Gira su GitHub Actions ogni 3 ore (Kross blocca le richieste dai Worker Cloudflare).
// Variabili: KROSS_USER, KROSS_PASS, CAL_URL, INGEST_TOKEN (KROSS_HOTEL_ID facoltativo).
import { collectFromKross } from './src/worker.js';

const need = ['KROSS_USER', 'KROSS_PASS', 'CAL_URL', 'INGEST_TOKEN'];
const missing = need.filter((k) => !process.env[k]);
if (missing.length) { console.error(`Mancano: ${missing.join(', ')}`); process.exit(1); }

const url = process.env.CAL_URL.replace(/\/+$/, '') + '/api/ingest';
const post = (body) => fetch(url, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${process.env.INGEST_TOKEN}` },
  body: JSON.stringify(body),
});

try {
  const payload = await collectFromKross(process.env);
  const res = await post(payload);
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`Calendario: HTTP ${res.status} ${out.error || ''}`);
  // Nei log solo i numeri, mai dati degli ospiti
  console.log(`OK: ${out.bookings} prenotazioni, ${out.removed} tolte, ${out.days} giorni di prezzi`);
  if (payload.warning) console.log(`Attenzione: ${payload.warning}`);
} catch (e) {
  console.error(`Errore: ${e.message}`);
  await post({ error: e.message }).catch(() => {});
  process.exit(1);
}
