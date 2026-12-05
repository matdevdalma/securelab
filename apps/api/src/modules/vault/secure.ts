// 🔒 VERSÃO CORRIGIDA
//
// Defesas deste arquivo, na mesma ordem das falhas de vuln.ts:
//  1. IDOR        → toda consulta filtra por id E user_id do usuário logado.
//                   Item de outra pessoa responde 404 (igual a "não existe"), sem confirmar que existe.
//  2. Texto puro  → AES-256-GCM com a chave do servidor (VAULT_KEY), preso ao dono pelo AAD.
//                   Um vazamento do banco mostra só texto cifrado.
//  3. XSS         → a defesa principal está no front-end (texto é sempre inserido como texto).
//                   Aqui, como camada extra, o nome do item recusa < e >.
//
// Evolução possível: criptografia de ponta a ponta (como o Bitwarden), com a chave derivada
// da senha mestra no navegador. Aí nem o servidor consegue ler os segredos.
import { Router } from 'express';
import { z } from 'zod';
import { HttpError } from '../../lib/http-error.js';
import { validate } from '../../lib/validate.js';
import { decryptSecret, encryptSecret } from '../../lib/vault-crypto.js';
import { currentUser, requireSecureUser } from '../auth/guards.js';
import type { ModuleContext } from '../types.js';

const itemSchema = z.strictObject({
  label: z
    .string()
    .trim()
    .min(1, 'Dê um nome ao item')
    .max(80, 'Nome com no máximo 80 caracteres')
    .refine((v) => !/[<>]/.test(v), 'O nome não pode conter < ou >'),
  secret: z.string().min(1, 'Informe o segredo').max(500, 'Segredo com no máximo 500 caracteres'),
});

const idParam = z.coerce.number().int().positive();

const NOT_FOUND = () => new HttpError(404, 'Item não encontrado', 'not_found');

export function buildVaultSecureRouter({ db, events }: ModuleContext): Router {
  const router = Router();
  router.use(requireSecureUser(db, events));

  /** Registra quando alguém pede um item que existe mas é de outra pessoa (tentativa de IDOR). */
  async function logIfIdor(req: Parameters<typeof events>[0], itemId: number, userId: number) {
    const { rows } = await db.query('SELECT 1 FROM vault_items WHERE id = $1', [itemId]);
    if (rows.length > 0) {
      await events(req, { type: 'idor_attempt', outcome: 'blocked', detail: { itemId, userId } });
    }
  }

  router.get('/items', async (_req, res) => {
    // a listagem nunca traz os segredos, só os nomes
    const { rows } = await db.query('SELECT id, label FROM vault_items WHERE user_id = $1 ORDER BY id', [
      currentUser(res).id,
    ]);
    res.json(rows);
  });

  router.post('/items', async (req, res) => {
    const input = validate(itemSchema, req.body);
    const userId = currentUser(res).id;
    const { rows } = await db.query(
      'INSERT INTO vault_items (user_id, label, secret) VALUES ($1, $2, $3) RETURNING id, label',
      [userId, input.label, encryptSecret(input.secret, userId)],
    );
    res.status(201).json(rows[0]);
  });

  router.get('/items/:id', async (req, res) => {
    const itemId = idParam.safeParse(req.params.id);
    if (!itemId.success) throw NOT_FOUND();
    const userId = currentUser(res).id;

    const { rows } = await db.query<{ id: number; label: string; secret: string }>(
      'SELECT id, label, secret FROM vault_items WHERE id = $1 AND user_id = $2',
      [itemId.data, userId],
    );
    const item = rows[0];
    if (!item) {
      await logIfIdor(req, itemId.data, userId);
      throw NOT_FOUND();
    }

    let secret: string;
    try {
      secret = decryptSecret(item.secret, userId);
    } catch {
      // texto cifrado adulterado ou copiado de outra conta: o GCM/AAD recusam
      await events(req, { type: 'vault_tampering', outcome: 'blocked', detail: { itemId: item.id } });
      throw new HttpError(422, 'Não foi possível abrir este item', 'decrypt_failed');
    }
    res.json({ id: item.id, label: item.label, secret });
  });

  router.delete('/items/:id', async (req, res) => {
    const itemId = idParam.safeParse(req.params.id);
    if (!itemId.success) throw NOT_FOUND();
    const userId = currentUser(res).id;

    const { rows } = await db.query('DELETE FROM vault_items WHERE id = $1 AND user_id = $2 RETURNING id', [
      itemId.data,
      userId,
    ]);
    if (!rows[0]) {
      await logIfIdor(req, itemId.data, userId);
      throw NOT_FOUND();
    }
    res.status(204).end();
  });

  return router;
}
