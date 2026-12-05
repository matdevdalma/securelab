-- Refresh tokens do modo seguro. Guardamos só o HASH (sha256) do token:
-- se o banco vazar, os tokens não podem ser usados.
-- "family" agrupa a cadeia de rotações de um mesmo login, para detectar reuso.
CREATE TABLE refresh_tokens (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  family     UUID NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX refresh_tokens_family_idx ON refresh_tokens(family);
