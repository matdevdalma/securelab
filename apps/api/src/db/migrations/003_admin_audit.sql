ALTER TABLE users ADD COLUMN display_name TEXT;

-- Log de auditoria do painel admin: quem fez o quê, em quem, quando e de onde.
CREATE TABLE audit_log (
  id         BIGSERIAL PRIMARY KEY,
  actor_id   INTEGER,
  action     TEXT NOT NULL,
  target_id  INTEGER,
  detail     JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip         TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX audit_log_created_at_idx ON audit_log(created_at DESC);

-- Somente inserção: nem a própria aplicação consegue alterar ou apagar um registro.
-- (Em produção, o usuário do banco da app também não teria permissão de TRUNCATE.)
CREATE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log é somente inserção';
END;
$$;

CREATE TRIGGER audit_log_no_update_or_delete
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
