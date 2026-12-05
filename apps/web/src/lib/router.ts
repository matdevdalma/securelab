import { useEffect, useState } from 'react';

const current = () => window.location.hash.slice(1) || '/';

/** Roteamento mínimo por hash (#/auth): o site é estático e não precisa de servidor para rotas. */
export function useHashRoute(): string {
  const [route, setRoute] = useState(current);

  useEffect(() => {
    const onChange = () => {
      setRoute(current());
      window.scrollTo(0, 0);
    };
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);

  return route;
}
