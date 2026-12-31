// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
  type DeviceKeys,
  type SecondKey,
  indexedDbKeyStore,
  indexedDbTabKeyStore,
  purgeTabKeys,
  tabKeyFresh,
  touchTabKey,
} from './keystore';

interface Req {
  result?: unknown;
  error?: unknown;
  onsuccess?: () => void;
  onerror?: () => void;
  onupgradeneeded?: () => void;
  onblocked?: () => void;
}

interface Tx {
  error?: unknown;
  oncomplete?: () => void;
  onerror?: () => void;
  onabort?: () => void;
  objectStore(name: string): unknown;
}

/** Just enough of IndexedDB for the key stores: one object store, requests that answer later. */
function fakeIndexedDb(): { factory: IDBFactory; data: Map<string, unknown>; refuseCommits(error: Error): void } {
  const data = new Map<string, unknown>();
  /** Once set, a transaction's requests succeed and it then aborts, as on a full disk. */
  let refusal: Error | undefined;
  const factory = {
    open(): Req {
      const req: Req = {};
      setTimeout(() => {
        req.result = {
          createObjectStore: () => undefined,
          close: () => undefined,
          transaction(): Tx {
            let outstanding = 0;
            let failed = false;
            const before = new Map(data);
            const tx: Tx = {
              objectStore: () => store,
            };
            const settle = () =>
              setTimeout(() => {
                if (outstanding !== 0 || failed) return;
                if (!refusal) return tx.oncomplete?.();
                data.clear();
                before.forEach((value, key) => data.set(key, value));
                tx.error = refusal;
                tx.onabort?.();
              }, 0);
            const run = (work: () => unknown): Req => {
              const request: Req = {};
              outstanding += 1;
              setTimeout(() => {
                try {
                  request.result = work();
                  request.onsuccess?.();
                } catch (error) {
                  failed = true;
                  request.error = error;
                  request.onerror?.();
                  tx.error = error;
                  tx.onerror?.();
                  // A request that failed and was not answered aborts its transaction.
                  tx.onabort?.();
                }
                outstanding -= 1;
                settle();
              }, 0);
              return request;
            };
            const store = {
              get: (key: string) => run(() => data.get(key)),
              getAllKeys: () => run(() => [...data.keys()]),
              add: (value: unknown, key: string) =>
                run(() => {
                  if (data.has(key)) throw Object.assign(new Error('exists'), { name: 'ConstraintError' });
                  data.set(key, value);
                  return key;
                }),
              put: (value: unknown, key: string) =>
                run(() => {
                  data.set(key, value);
                  return key;
                }),
              delete: (key: string) =>
                run(() => {
                  data.delete(key);
                  return undefined;
                }),
            };
            return tx;
          },
        };
        req.onupgradeneeded?.();
        req.onsuccess?.();
      }, 0);
      return req;
    },
  };
  return {
    factory: factory as unknown as IDBFactory,
    data,
    refuseCommits: (error: Error) => {
      refusal = error;
    },
  };
}

const NOW = 1_700_000_000_000;
const MAX = 14_000;

async function aesKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

describe('a page is fresh while it was heard from within the limit', () => {
  it('counts the limit and the clock running backwards as silent', () => {
    expect(tabKeyFresh(NOW - 1, NOW, MAX)).toBe(true);
    expect(tabKeyFresh(NOW - MAX + 1, NOW, MAX)).toBe(true);
    expect(tabKeyFresh(NOW - MAX, NOW, MAX)).toBe(false);
    expect(tabKeyFresh(NOW + 1, NOW, MAX)).toBe(false);
  });
});

describe('a tab key store', () => {
  it('keeps one non-extractable key per tab, and the first one added wins', async () => {
    const { factory } = fakeIndexedDb();
    const store = indexedDbTabKeyStore('tab-one', factory, () => NOW);
    expect(await store.load()).toBeUndefined();
    const first = await aesKey();
    expect(await store.add(first)).toBe(true);
    expect(await store.add(await aesKey())).toBe(false);
    expect(await store.load()).toBe(first);
    expect(await indexedDbTabKeyStore('tab-two', factory, () => NOW).load()).toBeUndefined();
    await store.clear();
    expect(await store.load()).toBeUndefined();
  });
});

describe('deleting the keys of closed tabs at the start of a page load', () => {
  async function withTabs() {
    const { factory, data } = fakeIndexedDb();
    // The trusted-device key and the DPoP pair are not tab keys and are never touched.
    data.set('device-wrap', await aesKey());
    data.set('dpop', { privateKey: 'x' });
    await indexedDbTabKeyStore('closed', factory, () => NOW - 60_000).add(await aesKey());
    await indexedDbTabKeyStore('reloading', factory, () => NOW - 3_000).add(await aesKey());
    await indexedDbTabKeyStore('quiet-but-open', factory, () => NOW - 120_000).add(await aesKey());
    return { factory, data };
  }

  it('deletes a key whose page has been silent past the reload window, so what it sealed cannot open', async () => {
    const { factory, data } = await withTabs();
    await purgeTabKeys({ now: NOW, maxAgeMs: MAX, factory, isOpen: async (id) => id === 'quiet-but-open' });
    expect([...data.keys()].sort()).toEqual(['device-wrap', 'dpop', 'tab-wrap:quiet-but-open', 'tab-wrap:reloading']);
  });

  it('keeps a key that was stamped again, which is what an open page does every few seconds', async () => {
    const { factory, data } = await withTabs();
    await touchTabKey('closed', NOW - 1_000, factory);
    await purgeTabKeys({ now: NOW, maxAgeMs: MAX, factory, isOpen: async () => false });
    expect(data.has('tab-wrap:closed')).toBe(true);
    expect(data.has('tab-wrap:quiet-but-open')).toBe(false);
  });

  it('does not make a key that is not there, and deletes a record it cannot read', async () => {
    const { factory, data } = fakeIndexedDb();
    await touchTabKey('nobody', NOW, factory);
    expect(data.size).toBe(0);
    data.set('tab-wrap:damaged', 'not a record');
    await purgeTabKeys({ now: NOW, maxAgeMs: MAX, factory });
    expect(data.size).toBe(0);
  });
});

describe('the DPoP record', () => {
  const pair = (name: string) => ({ privateKey: `${name}-private`, publicKey: `${name}-public` }) as unknown as DeviceKeys;
  const second = (byte: number): SecondKey => ({
    publicKey: new Uint8Array(2592).fill(byte),
    wrapKey: {} as CryptoKey,
    iv: new Uint8Array(12),
    sealed: new Uint8Array(48),
  });

  it('keeps the first pair saved', async () => {
    const { factory, data } = fakeIndexedDb();
    const store = indexedDbKeyStore(factory);
    expect(await store.add(pair('first'))).toBe(true);
    expect(await store.add(pair('later'))).toBe(false);
    expect(data.get('dpop')).toEqual(pair('first'));
  });

  it('saves and deletes nothing that did not commit, although its request succeeded', async () => {
    const { factory, data, refuseCommits } = fakeIndexedDb();
    const store = indexedDbKeyStore(factory);
    await store.add(pair('p'));
    refuseCommits(Object.assign(new Error('full'), { name: 'QuotaExceededError' }));
    const full = { name: 'QuotaExceededError' };
    await expect(store.addSecond(second(1))).rejects.toMatchObject(full);
    await expect(store.retire()).rejects.toMatchObject(full);
    await expect(store.clear()).rejects.toMatchObject(full);
    expect(data.get('dpop')).toEqual(pair('p'));

    data.clear();
    await expect(store.add(pair('p'))).rejects.toMatchObject(full);
    expect(data.has('dpop')).toBe(false);
  });

  it('gives a pair a second key only while it has none, under its old names', async () => {
    const { factory, data } = fakeIndexedDb();
    const store = indexedDbKeyStore(factory);
    await store.addSecond(second(1));
    expect(data.has('dpop')).toBe(false);
    await store.add(pair('p'));
    await store.addSecond(second(1));
    await store.addSecond(second(2));
    expect(data.get('dpop')).toEqual({ ...pair('p'), second: second(1) });
  });

  it('retires the pair of the key named, or one with none that can be read', async () => {
    const { factory, data } = fakeIndexedDb();
    const store = indexedDbKeyStore(factory);
    await store.add({ ...pair('p'), second: second(1) });
    await store.retire(second(2).publicKey);
    await store.retire();
    expect(data.has('dpop')).toBe(true);
    await store.retire(second(1).publicKey);
    expect(data.has('dpop')).toBe(false);

    for (const unreadable of [pair('none'), { ...pair('short'), second: { ...second(1), iv: new Uint8Array(1) } }]) {
      data.set('dpop', unreadable);
      await store.retire();
      expect(data.has('dpop')).toBe(false);
    }
  });
});
