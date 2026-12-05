import type { LabMode } from './lab-mode';

export interface LabAttack {
  id: string;
  name: string;
  owasp: string;
}

export type ModuleStatus = 'ready' | 'building' | 'planned';

export interface LabModuleInfo {
  id: string;
  name: string;
  description: string;
  phase: 1 | 2 | 3;
  status: ModuleStatus;
  attacks: LabAttack[];
}

export interface ModulesResponse {
  vulnEnabled: boolean;
  modules: LabModuleInfo[];
}

export async function fetchModules(signal?: AbortSignal): Promise<ModulesResponse> {
  const res = await fetch('/api/modules', { signal });
  if (!res.ok) throw new Error(`Falha ao carregar módulos (${res.status})`);
  return res.json() as Promise<ModulesResponse>;
}

export interface ApiResult<T = any> {
  status: number;
  ok: boolean;
  body: T;
}

interface CallOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  body?: unknown;
  token?: string;
}

/** Chama a API do modo indicado: call('vuln', '/auth/login', ...) → POST /api/vuln/auth/login */
export async function call<T = unknown>(mode: LabMode, path: string, opts: CallOptions = {}): Promise<ApiResult<T>> {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;

  const res = await fetch(`/api/${mode}${path}`, {
    method: opts.method ?? (opts.body !== undefined ? 'POST' : 'GET'),
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });

  const text = await res.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { status: res.status, ok: res.ok, body: body as T };
}
