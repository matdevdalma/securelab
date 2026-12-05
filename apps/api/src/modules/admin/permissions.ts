// RBAC: cada papel tem uma lista de permissões; as rotas pedem permissões, nunca papéis.
// Assim, criar um papel novo (ex.: "suporte") é mexer só nesta tabela.
export const PERMISSIONS = ['users:read', 'users:manage', 'audit:read'] as const;
export type Permission = (typeof PERMISSIONS)[number];

export const ROLES = ['user', 'manager', 'admin'] as const;
export type Role = (typeof ROLES)[number];

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  user: [],
  manager: ['users:read'],
  admin: ['users:read', 'users:manage', 'audit:read'],
};

export function can(role: string, permission: Permission): boolean {
  return (ROLE_PERMISSIONS as Record<string, readonly Permission[] | undefined>)[role]?.includes(permission) ?? false;
}
