import type { Cache } from '@dovo/core';
let database: Promise<IDBDatabase> | undefined;
function db(): Promise<IDBDatabase> {
  return (database ??= new Promise((resolve, reject) => {
    const request = indexedDB.open('dovo-pass', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('encrypted');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  }));
}
export const browserCache: Cache = {
  async get(key) {
    const database = await db();
    return new Promise((resolve, reject) => {
      const tx = database.transaction('encrypted', 'readonly'),
        request = tx.objectStore('encrypted').get(key);
      request.onsuccess = () => resolve(typeof request.result === 'string' ? request.result : null);
      request.onerror = () => reject(request.error);
    });
  },
  async set(key, value) {
    const database = await db();
    return new Promise((resolve, reject) => {
      const tx = database.transaction('encrypted', 'readwrite');
      tx.objectStore('encrypted').put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error ?? new Error('Encrypted cache could not be saved.'));
    });
  },
};
