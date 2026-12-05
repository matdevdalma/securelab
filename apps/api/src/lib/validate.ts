import { z } from 'zod';
import { HttpError } from './http-error.js';

/** Valida a entrada e lança 400 com as mensagens do zod. Nada de dado não validado chega ao banco. */
export function validate<S extends z.ZodType>(schema: S, data: unknown): z.output<S> {
  const result = schema.safeParse(data);
  if (!result.success) {
    const message = result.error.issues
      .map((i) => (i.code === 'unrecognized_keys' ? `Campo não permitido: ${i.keys.join(', ')}` : i.message))
      .join('; ');
    throw new HttpError(400, message, 'validation_error');
  }
  return result.data;
}
