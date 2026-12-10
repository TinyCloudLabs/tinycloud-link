CREATE TABLE IF NOT EXISTS released_names (
  name TEXT PRIMARY KEY,
  previous_subject TEXT NOT NULL,
  released_at TIMESTAMPTZ NOT NULL,
  cooldown_until TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_released_names_cooldown_until
  ON released_names(cooldown_until);
