# Calendario Appartamenti Brigadoi (Cloudflare)

Calendario protetto da PIN per Casa Mattia (Bilo), Casa Marika (Trilo) e Casa Tone.
Ogni 3 ore GitHub Actions (`sync-runner.mjs`) entra in Krossbooking con l'utente `sync`
(senza 2FA, sola lettura), scarica prenotazioni, prezzi e disponibilità e li manda al Worker Cloudflare,
che li salva in un database D1. La lettura non gira su Cloudflare perché Kross blocca le richieste
che partono dai Worker (HTTP 403).
Sostituisce il flusso n8n + `prenotazioni.json` su GitHub.

## Cosa c'è dentro

| File | Cosa fa |
|---|---|
| `src/worker.js` | API del calendario, PIN e profili, client Kross, ricezione dati (`/api/ingest`) |
| `sync-runner.mjs` | Legge Kross e manda i dati al Worker (lo lancia GitHub Actions) |
| `.github/workflows/sync-kross.yml` | Timer ogni 3 ore su GitHub Actions |
| `public/index.html` | Il calendario (PWA, si aggiunge alla schermata Home) |
| `schema.sql` | Tabelle del database D1 |
| `wrangler.toml` | Configurazione Cloudflare, regole del preventivo |
| `test/calendario.test.js` | Prove su database finto: `npm test` (Node 22) |

## Profili

| PIN | Vede | Preventivo | Importi ed email |
|---|---|---|---|
| Mattia | tutti e tre | sì | sì |
| Genitori | tutti e tre | sì | si |
| Sardegna | solo Casa Mattia e Casa Marika | no | no |

Lenzuola (Non indicato / Lenzuola da mettere / Le porta il cliente) e telefono li cambiano solo Mattia e Genitori. Le note per le pulizie le scrivono tutti. Il telefono cambiato a mano vale solo nel calendario: svuotando il campo torna quello di Kross.

## Preventivo

Prezzo base = somma dei prezzi notte della tariffa Standard su Kross.
- Diretta = base (pulizia finale già inclusa nel listino)
- Booking = base +20%
- Airbnb = base +15%
- Sotto le 7 notti ogni notte costa il 15% in più (arrotondato ai 5 euro), come nel listino
- Tassa di soggiorno: inclusa a Casa Tone, esclusa in Sardegna (2,50 euro a persona a notte)

Le percentuali e le pulizie si cambiano in `wrangler.toml` (sezione `[vars]`), poi `npx wrangler deploy`.
Il preventivo controlla anche prenotazioni sovrapposte, blocchi e soggiorno minimo impostati su Kross.

## Messa online

Calendario: https://calendario-appartamenti.noisy-fire-baa0.workers.dev

Cloudflare (PowerShell, in questa cartella):

```powershell
npx wrangler deploy
npx wrangler secret put PIN_MATTIA       # 6 cifre
npx wrangler secret put PIN_GENITORI     # 6 cifre, diverso
npx wrangler secret put PIN_SARDEGNA     # 6 cifre, diverso
[guid]::NewGuid().ToString() + [guid]::NewGuid().ToString() | npx wrangler secret put SESSION_SECRET
npx wrangler secret put INGEST_TOKEN     # stessa chiave messa su GitHub
```

GitHub (repo privato con dentro la cartella `app/` e il workflow), Settings > Secrets and variables > Actions:
- `KROSS_USER` = `sync`
- `KROSS_PASS` = password dell'utente sync (almeno una maiuscola, Kross la pretende)
- `CAL_URL` = indirizzo del calendario qui sopra
- `INGEST_TOKEN` = stessa chiave messa su Cloudflare

Primo giro a mano: GitHub > Actions > "Sync Kross -> calendario" > Run workflow. Deve finire in verde con "OK: N prenotazioni".
Poi si può spegnere n8n.

## Timer ogni 3 ore

GitHub da solo salta spesso gli orari dei workflow pianificati. Per questo il timer vero è sul Worker Cloudflare
(`crons` in `wrangler.toml`): ogni 3 ore chiama GitHub e fa partire "Sync Kross -> calendario".
Serve il segreto `GH_DISPATCH_TOKEN` sul Worker: un token GitHub "fine-grained" limitato al repo
`calendario-appartamenti` con permesso **Actions: Read and write**. Si imposta con
`npx wrangler secret put GH_DISPATCH_TOKEN`. Lo stesso token fa funzionare il pulsante "Aggiorna adesso da Kross" (profilo Mattia).

## Se qualcosa non va

- Se Kross manda zero prenotazioni o una risposta in formato sconosciuto, il giro si ferma con un errore e **non cancella niente**. Il pallino diventa arancione, poi rosso.
- Errori del timer (per esempio token mancante) compaiono dal profilo Mattia come "Timer: ...".
- PIN: al massimo 8 tentativi ogni 15 minuti per indirizzo, anche se arrivano tutti insieme. Un accesso riuscito azzera il conto.

- Pallino rosso o arancione in alto: l'ultimo aggiornamento da Kross è vecchio. Dal profilo Mattia il messaggio d'errore è scritto in fondo alla pagina.
- Il workflow su GitHub è rosso: apri il giro fallito per leggere l'errore (nei log ci sono solo numeri, mai dati ospiti).
- "Kross chiede il codice 2FA": all'utente `sync` è stato dato un privilegio di amministrazione. Toglilo in Kross (Configurazione > Gestione login di accesso).
- Log del Worker in tempo reale: `npx wrangler tail`.
- L'API usata è quella interna del pannello Kross (v6), non documentata: se Kross cambia qualcosa il sync può rompersi. Alternativa stabile: chiedere una API key ufficiale da Configurazione > Api.
