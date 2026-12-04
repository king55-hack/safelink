-- Daily usage counters against bots: per-visitor (a keyed one-way code, never the IP) and whole-site (VirusTotal).
CREATE TABLE IF NOT EXISTS usage_daily (
  day TEXT    NOT NULL,
  key TEXT    NOT NULL,
  n   INTEGER NOT NULL,
  PRIMARY KEY (day, key)
);
