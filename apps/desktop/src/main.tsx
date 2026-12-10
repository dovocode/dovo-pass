import React from 'react';
import { createRoot } from 'react-dom/client';
import { App, configurePlatform } from '@dovo/ui';
import { save } from '@tauri-apps/plugin-dialog';
import { writeFile } from '@tauri-apps/plugin-fs';
import { writeText } from '@tauri-apps/plugin-clipboard-manager';
import { configureDeviceUnlock } from '@dovo/ui/device-unlock';
import {
  checkStatus,
  hasData,
  setData,
  getData,
  removeData,
  BiometryType,
} from '@choochmeque/tauri-plugin-biometry-api';
import '@dovo/ui/style.css';
const entry = { domain: 'com.dovocode.pass.unlock', name: 'identity-v1' };
configureDeviceUnlock({
  async status() {
    try {
      const value = await checkStatus();
      const label = value.biometryType === BiometryType.TouchID ? 'Touch ID' : 'Windows Hello';
      return {
        available: value.isAvailable,
        enabled: await hasData(entry),
        label,
      };
    } catch (error) {
      if (String(error).includes('not supported'))
        return { available: false, enabled: false, label: 'Device authentication' };
      throw error;
    }
  },
  save: (data) => setData({ ...entry, data }),
  read: async () => (await getData({ ...entry, reason: 'Unlock Dovo Pass' })).data,
  remove: () => removeData(entry),
});
configurePlatform({
  async save(name, bytes) {
    const path = await save({ defaultPath: name });
    if (!path) return false;
    await writeFile(path, bytes);
    return true;
  },
  copy: writeText,
});
createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App
      defaultApiUrl={import.meta.env.VITE_API_URL ?? 'http://localhost:3001'}
      clientName="Desktop app"
    />
  </React.StrictMode>,
);
