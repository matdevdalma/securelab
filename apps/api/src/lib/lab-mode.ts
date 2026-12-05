export const LAB_MODES = ['vuln', 'secure'] as const;
export type LabMode = (typeof LAB_MODES)[number];
