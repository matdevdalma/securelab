import type { QueryResultRow } from 'pg';

/**
 * O mínimo que a app precisa de um banco. O pg.Pool atende a isso em produção,
 * e nos testes usamos um PostgreSQL em memória (PGlite) com a mesma interface.
 */
export interface Db {
  query<R extends QueryResultRow = QueryResultRow>(text: string, params?: unknown[]): Promise<{ rows: R[] }>;
}
