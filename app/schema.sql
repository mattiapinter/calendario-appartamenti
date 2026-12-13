-- Calendario Appartamenti Brigadoi: schema D1
-- Applica con: npx wrangler d1 execute calendario-appartamenti --remote --file=schema.sql

CREATE TABLE IF NOT EXISTS bookings (
  id             TEXT PRIMARY KEY,        -- "<id_reservation>-<room>"
  reservation_id INTEGER NOT NULL,
  code           TEXT,                    -- es. 98/2026
  room           TEXT NOT NULL,           -- mattia | marika | tone
  guest          TEXT,
  arrival        TEXT NOT NULL,           -- YYYY-MM-DD
  departure      TEXT NOT NULL,
  nights         INTEGER,
  guests         INTEGER,
  phone          TEXT,
  email          TEXT,
  country        TEXT,
  channel        TEXT,                    -- nome leggibile (Booking, Airbnb, ...)
  channel_code   TEXT,
  status         TEXT,                    -- Confermata, Cancellata, ...
  cancelled      INTEGER NOT NULL DEFAULT 0,
  cancelled_at   TEXT,
  total          REAL,
  kross_note     TEXT,
  booked_at      TEXT,
  kross_updated  TEXT,
  first_seen     TEXT NOT NULL,
  last_seen      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bookings_dates ON bookings (arrival, departure);
CREATE INDEX IF NOT EXISTS idx_bookings_room ON bookings (room);

-- Campi compilati a mano dal calendario (non arrivano da Kross)
CREATE TABLE IF NOT EXISTS extras (
  booking_id  TEXT PRIMARY KEY,
  lenzuola    INTEGER NOT NULL DEFAULT 0,
  notes       TEXT,
  phone       TEXT,                       -- override se Kross non ha il numero
  guests      INTEGER,                    -- override
  updated_at  TEXT,
  updated_by  TEXT
);

-- Prezzo base (tariffa Standard, Booking Engine) e disponibilita per giorno
CREATE TABLE IF NOT EXISTS days (
  room      TEXT NOT NULL,
  date      TEXT NOT NULL,
  price     REAL,
  min_stay  INTEGER,
  free      INTEGER,
  closed    INTEGER,
  PRIMARY KEY (room, date)
);

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts (
  ip  TEXT NOT NULL,
  ts  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts ON login_attempts (ip, ts);
