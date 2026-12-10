import React from 'react';
import { createRoot } from 'react-dom/client';
import { App } from '@dovo/ui';
import { configureBrowserDeviceUnlock } from '@dovo/ui/browser-device-unlock';
import '@dovo/ui/style.css';
configureBrowserDeviceUnlock();
createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App defaultApiUrl={import.meta.env.VITE_API_URL ?? 'http://localhost:3001'} />
  </React.StrictMode>,
);
