-- Mesmo esquema nos dois bancos. A diferença entre os modos está no CÓDIGO que acessa os dados:
-- o modo vulnerável grava senha fraca, monta SQL concatenando strings, não checa dono, etc.

CREATE TABLE users (
  id            SERIAL PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'manager', 'admin')),
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until  TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE vault_items (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label      TEXT NOT NULL,
  secret     TEXT NOT NULL, -- modo seguro: ciphertext AES-256-GCM; modo vulnerável: texto puro
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX vault_items_user_id_idx ON vault_items(user_id);

-- Usado só no banco seguro: registro de tudo que acontece no lab (base da Central de monitoramento).
CREATE TABLE security_events (
  id         BIGSERIAL PRIMARY KEY,
  mode       TEXT NOT NULL CHECK (mode IN ('vuln', 'secure')),
  module     TEXT NOT NULL,
  type       TEXT NOT NULL,
  outcome    TEXT NOT NULL CHECK (outcome IN ('allowed', 'blocked', 'exploited')),
  ip         TEXT,
  user_agent TEXT,
  detail     JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX security_events_created_at_idx ON security_events(created_at DESC);
