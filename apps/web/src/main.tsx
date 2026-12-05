import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { LabModeProvider } from './lib/lab-mode';
import { SessionProvider } from './lib/session';
import './styles.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <LabModeProvider>
      <SessionProvider>
        <App />
      </SessionProvider>
    </LabModeProvider>
  </StrictMode>,
);
