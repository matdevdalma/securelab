import { ModulePage } from '../../components/ModulePage';
import type { LabModuleInfo } from '../../lib/api';
import { AuthPlayground } from './AuthPlayground';
import { authAttacks } from './attacks';

export function AuthPage({ module }: { module: LabModuleInfo }) {
  return (
    <ModulePage
      module={module}
      intro={
        <>
          Troque o modo no topo e rode o mesmo ataque nas duas versões. Os alvos são contas falsas do lab, como a{' '}
          <code>vitima@securelab.dev</code>.
        </>
      }
      playground={<AuthPlayground />}
      attacks={authAttacks}
    />
  );
}
