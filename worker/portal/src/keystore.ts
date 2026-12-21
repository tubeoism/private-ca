// Keeps the pending key pair in IndexedDB between "send request" and "download certificate".
// CryptoKey objects are stored as-is (structured clone); they never leave this browser.
const DB = "private-ca";
const STORE = "pending-keys";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export const saveKey = (id: string, keys: CryptoKeyPair) => tx("readwrite", (s) => s.put(keys, id));
export const loadKey = (id: string) => tx<CryptoKeyPair | undefined>("readonly", (s) => s.get(id) as IDBRequest<CryptoKeyPair | undefined>);
export const deleteKey = (id: string) => tx("readwrite", (s) => s.delete(id));
export const allKeyIds = () => tx<IDBValidKey[]>("readonly", (s) => s.getAllKeys());
