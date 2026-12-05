import { LAB_MODES } from '../lib/lab-mode.js';
import { closePools, getPool } from './pool.js';
import { LAB_ACCOUNTS, seedLab } from './seed-lab.js';

async function main(): Promise<void> {
  for (const mode of LAB_MODES) {
    await seedLab(getPool(mode), mode);
    console.log(`[${mode}] contas do lab criadas: ${Object.values(LAB_ACCOUNTS).map((a) => a.email).join(', ')}`);
  }
}

main()
  .catch((err: unknown) => {
    console.error('Falha no seed:', err);
    process.exitCode = 1;
  })
  .finally(closePools);
