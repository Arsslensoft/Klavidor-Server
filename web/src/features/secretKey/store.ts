// The Secret Keys this browser holds, one per account address (the server is this page's origin, and
// the browser keeps its storage per origin). Each is kept in IndexedDB, encrypted under a key of
// this browser that can't be read out of it. On a shared computer the key is held by this page only.
//
// An address that has used a key here is remembered even when the key itself is not kept: from then on
// nothing is tried for that account without it. The same holds while a key is on its way: once one
// was sent, or brought along from another address, the password is never sent alone unless the person
// says the account has none. Storage that can't be read says nothing of an account:
// it stops whatever asked, and nothing is written over what it holds.
import { SecretKeyStoreError } from '@/lib/errors';
import { SETTLE_AFTER_MS } from '@/lib/unsureNotes';

const DATABASE = 'kemlock-secret-key';
const STORE = 'held';
const WRAP = 'wrap';
const AAD = 'kemlock/v1/secret-key-local:';

/** What the browser keeps of one account: its keys, encrypted. */
interface SealedKey {
  iv: Uint8Array<ArrayBuffer>;
  data: ArrayBuffer;
}

interface Record_ {
  current?: SealedKey;
  pending?: SealedKey;
  carried?: SealedKey;
  /** Keys sent before the waiting one, none of them answered either. */
  earlier?: SealedKey[];
  /** When the waiting key was last sent. */
  sentAt?: number;
  /** A key has opened the account here. */
  used: boolean;
  /** The key version `current` is of, where the account's copy has said so. */
  version?: number;
  /** A key was sent for the account, or brought along to this address: one may be in use. */
  expected?: boolean;
  /** ... and the account may still have none: the sign-in lets the person say so. */
  optional?: boolean;
  shared: boolean;
}

/** The keys of an account as this page holds them, where storage doesn't. */
type Here = Partial<Record<Slot, string>> & { earlier?: string[] };
type Slot = 'current' | 'pending' | 'carried';
const SLOTS: readonly Slot[] = ['current', 'pending', 'carried'];

export interface HeldSecretKeys {
  /** The key that last opened the account. */
  current?: string;
  /** A key sent to the server with no answer yet: it may or may not be the account's. */
  pending?: string;
  /** The key of an account that asked to move to this address: it says nothing of who has it now. */
  carried?: string;
  /** Keys sent before `pending` and never answered: any of them may be the account's. */
  earlier?: string[];
  /** A key has opened the account here, or one may be in use: the password is never sent alone. */
  used: boolean;
  /** A key has opened the account in this browser. */
  known: boolean;
  /** Nothing here says the account has a key for certain: the person may say it has none. */
  mayBeWithout: boolean;
  /** The key version `current` is of, where known. */
  version?: number;
  /** "This is a shared computer": keys are not kept. */
  shared: boolean;
}

/** Where the records live. The real one is IndexedDB; a browser with none keeps them in the page. */
export interface SecretKeyBackend {
  get(name: string): Promise<unknown>;
  put(name: string, value: unknown): Promise<void>;
  /** Stores `value` unless something is there, and returns what is there then. */
  add(name: string, value: unknown): Promise<unknown>;
}

export interface SecretKeyStore {
  find(email: string): Promise<HeldSecretKeys>;
  /**
   * Keeps the key that opened the account, or that the server took for a new one. `version` is the
   * account's key version the key is of, where the account's own copy said it.
   */
  confirm(email: string, key: string, version?: number): Promise<void>;
  /**
   * Keeps a key that is about to be sent, so that a lost answer doesn't lose it. `passwordOnly` says
   * the account signs in with its password alone until the server takes it.
   */
  pend(email: string, key: string, options?: { passwordOnly?: boolean }): Promise<void>;
  /**
   * The server refused the key: it waits no more. With `key`, only that one is dropped: another tab,
   * or an earlier try, may be waiting on the answer for its own.
   */
  dropPending(email: string, key?: string): Promise<void>;
  /**
   * The account answered to something else (the password alone, another key's copy). A waiting key
   * goes as with `dropPending`, unless one was sent so lately that it may still be taken.
   */
  settle(email: string, key?: string): Promise<void>;
  setShared(email: string, shared: boolean): Promise<void>;
  /** The account's keys, for the address it is about to have. */
  carry(from: string, to: string): Promise<void>;
  /** The account is gone. */
  forget(email: string): Promise<void>;
  /** The session ended: what this page holds of any account's keys goes. */
  signedOut(): Promise<void>;
}

/** Drops the keys this page holds each time a session ends, however it ends. */
export function forgetKeysOnSignOut(
  session: { getState: () => { status: string }; subscribe: (listener: () => void) => unknown },
  store: Pick<SecretKeyStore, 'signedOut'>,
): void {
  let signedIn = session.getState().status !== 'signed-out';
  session.subscribe(() => {
    const now = session.getState().status !== 'signed-out';
    if (signedIn && !now) void store.signedOut();
    signedIn = now;
  });
}

const address = (email: string) => email.trim().toLowerCase();

export function createSecretKeyStore(
  backend: SecretKeyBackend,
  subtle: () => SubtleCrypto = () => crypto.subtle,
  now: () => number = () => Date.now(),
): SecretKeyStore {
  // The keys of a shared computer, and any the browser's storage did not take: for this page only.
  const memory = new Map<string, Here>();
  // Writes of one address run one after another: two read-then-write steps must not cross.
  let tail: Promise<unknown> = Promise.resolve();
  const queued = <T>(step: () => Promise<T>): Promise<T> => {
    const run = tail.then(step, step);
    tail = run.catch(() => undefined);
    return run;
  };

  /** A read of the browser's storage, tried twice: one transaction may fail for a passing reason. */
  async function stored(name: string): Promise<unknown> {
    try {
      return await backend.get(name).catch(() => backend.get(name));
    } catch {
      throw new SecretKeyStoreError();
    }
  }

  async function wrapKey(): Promise<CryptoKey> {
    const held = (await stored(WRAP)) as CryptoKey | undefined;
    if (held) return held;
    const fresh = await subtle().generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    // Another tab may have made its key meanwhile: the one stored is the one used.
    return (await backend.add(WRAP, fresh)) as CryptoKey;
  }

  const aad = (email: string) => new TextEncoder().encode(AAD + email);

  async function seal(email: string, key: string): Promise<SealedKey> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await subtle().encrypt(
      { name: 'AES-GCM', iv, additionalData: aad(email) },
      await wrapKey(),
      new TextEncoder().encode(key),
    );
    return { iv, data };
  }

  async function open(email: string, sealed: SealedKey | undefined): Promise<string | undefined> {
    if (!sealed) return undefined;
    // The wrap key that can't be read is the storage failing; a copy it can't open is a broken copy.
    const wrapping = await wrapKey().catch(() => {
      throw new SecretKeyStoreError();
    });
    try {
      const plainBytes = await subtle().decrypt(
        { name: 'AES-GCM', iv: sealed.iv, additionalData: aad(email) },
        wrapping,
        sealed.data,
      );
      return new TextDecoder().decode(plainBytes);
    } catch {
      return undefined;
    }
  }

  async function read(email: string): Promise<Record_> {
    const held = (await stored(`account:${email}`)) as Record_ | undefined;
    return held ?? { used: false, shared: false };
  }

  /** The keys that waited before the one waiting now, from the page and from storage. */
  async function before(name: string, record: Record_ | undefined, here: Here | undefined): Promise<string[]> {
    const opened = await Promise.all((record?.earlier ?? []).map((sealed) => open(name, sealed)));
    return [...new Set([...(here?.earlier ?? []), ...opened.filter((key): key is string => key !== undefined)])];
  }

  /** Puts them where the record keeps keys, and in the page where it doesn't. */
  async function setBefore(name: string, record: Record_, here: Here, keys: string[]): Promise<void> {
    delete record.earlier;
    delete here.earlier;
    if (keys.length === 0) return;
    if (!record.shared) {
      try {
        record.earlier = await Promise.all(keys.map((key) => seal(name, key)));
        return;
      } catch {
        // The page holds them.
      }
    }
    here.earlier = keys;
  }

  async function find(email: string): Promise<HeldSecretKeys> {
    const name = address(email);
    const record = await read(name);
    const here = memory.get(name);
    const keys: Here = {};
    for (const slot of SLOTS) {
      const key = here?.[slot] ?? (await open(name, record[slot]));
      if (key !== undefined) keys[slot] = key;
    }
    const known = record.used || here?.current !== undefined;
    const earlier = (await before(name, record, here)).filter((key) => key !== keys.pending);
    return {
      ...keys,
      ...(earlier.length > 0 ? { earlier } : {}),
      // A copy that no longer opens still says that a key may be in use.
      used:
        known ||
        record.expected === true ||
        record.pending !== undefined ||
        record.current !== undefined ||
        here?.pending !== undefined ||
        earlier.length > 0,
      known,
      mayBeWithout: !known && record.optional === true,
      ...(record.version !== undefined ? { version: record.version } : {}),
      shared: record.shared,
    };
  }

  /** Writes one slot of an account's record, keeping the key in the page where it isn't stored. */
  async function keep(
    email: string,
    slot: Slot,
    key: string,
    change: (record: Record_, previous: string | undefined) => void,
  ): Promise<void> {
    const name = address(email);
    let record: Record_;
    try {
      record = await read(name);
    } catch {
      // Nothing is written over what could not be read: the page holds the key.
      const held: Here = { ...memory.get(name) };
      if (slot === 'pending' && held.pending !== undefined && held.pending !== key) {
        held.earlier = [...(held.earlier ?? []), held.pending];
      }
      memory.set(name, { ...held, [slot]: key });
      return;
    }
    const next: Record_ = { ...record };
    const here: Here = { ...memory.get(name) };
    const previous = here[slot] ?? (await open(name, record[slot]).catch(() => undefined));
    change(next, previous);
    let earlier = await before(name, next, here).catch((): string[] => []);
    // A key that was waiting is kept beside the new one: the server may have taken either.
    if (slot === 'pending') {
      if (previous !== undefined && previous !== key) earlier.push(previous);
      next.sentAt = now();
    }
    if (slot !== 'carried') earlier = earlier.filter((other) => other !== key);
    // A key that opened the account is no longer waiting to be taken, and none is in doubt.
    if (slot === 'current') {
      const waiting = here.pending ?? (await open(name, next.pending).catch(() => undefined));
      if (waiting === key) {
        delete next.pending;
        delete here.pending;
      }
      delete next.carried;
      delete here.carried;
    }
    let stored = false;
    if (!next.shared) {
      try {
        next[slot] = await seal(name, key);
        stored = true;
      } catch {
        // The page holds it; a reload asks for it.
      }
    }
    await setBefore(name, next, here, earlier);
    try {
      await backend.put(`account:${name}`, next);
    } catch {
      stored = false;
      if (earlier.length > 0) here.earlier = earlier;
    }
    if (stored) delete here[slot];
    else here[slot] = key;
    memory.set(name, here);
  }

  async function drop(name: string, key?: string): Promise<void> {
    const here = memory.get(name);
    const record = await read(name).catch(() => undefined);
    if (key !== undefined) {
      const waiting = here?.pending ?? (await open(name, record?.pending).catch(() => undefined));
      const earlier = await before(name, record, here).catch((): string[] => []);
      const rest = earlier.filter((other) => other !== key);
      const another = waiting !== undefined && waiting !== key;
      if (another && rest.length === earlier.length) return;
      // Where an earlier one still waits, it is the one waiting now.
      const newest = another ? undefined : rest.pop();
      if (record && (another || newest !== undefined)) {
        const next: Record_ = { ...record };
        const kept: Here = { ...here };
        if (newest !== undefined) {
          delete next.pending;
          delete kept.pending;
          if (next.shared) kept.pending = newest;
          else {
            try {
              next.pending = await seal(name, newest);
            } catch {
              kept.pending = newest;
            }
          }
        }
        await setBefore(name, next, kept, rest);
        memory.set(name, kept);
        await backend.put(`account:${name}`, next).catch(() => undefined);
        return;
      }
    }
    if (here) {
      delete here.pending;
      delete here.carried;
      delete here.earlier;
    }
    if (!record || (!record.pending && !record.carried && !record.expected && !record.earlier)) return;
    delete record.pending;
    delete record.carried;
    delete record.earlier;
    delete record.sentAt;
    delete record.expected;
    delete record.optional;
    await backend.put(`account:${name}`, record).catch(() => undefined);
  }

  return {
    find,
    confirm: (email, key, version) =>
      queued(() =>
        keep(email, 'current', key, (record, previous) => {
          record.used = true;
          delete record.expected;
          delete record.optional;
          if (version !== undefined) record.version = version;
          // Another key than before: what was known of the old one's version says nothing of it.
          else if (previous !== key) delete record.version;
        }),
      ),
    pend: (email, key, options = {}) =>
      queued(() =>
        keep(email, 'pending', key, (record) => {
          record.expected = true;
          if (options.passwordOnly && !record.used) record.optional = true;
          else delete record.optional;
        }),
      ),
    dropPending: (email, key) => queued(() => drop(address(email), key)),
    settle: (email, key) =>
      queued(async () => {
        const name = address(email);
        const record = await read(name).catch(() => undefined);
        // Storage that can't be read says nothing; a key sent a moment ago may still be taken.
        if (!record || (record.sentAt !== undefined && now() - record.sentAt < SETTLE_AFTER_MS)) return;
        await drop(name, key);
      }),
    setShared: (email, shared) =>
      queued(async () => {
        const name = address(email);
        const record = await read(name).catch(() => undefined);
        if (!record || record.shared === shared) return;
        const earlier = await before(name, record, memory.get(name));
        const next: Record_ = { ...record, shared };
        for (const slot of SLOTS) delete next[slot];
        delete next.earlier;
        if (shared) {
          // What was kept stays with this page, and leaves the browser's storage.
          const here: Here = { ...memory.get(name) };
          for (const slot of SLOTS) {
            const key = here[slot] ?? (await open(name, record[slot]));
            if (key !== undefined) here[slot] = key;
          }
          if (earlier.length > 0) here.earlier = earlier;
          memory.set(name, here);
          // A key that was waiting still says one may be in use.
          if (record.pending) next.expected = true;
        } else {
          const here = memory.get(name);
          try {
            for (const slot of SLOTS) {
              const key = here?.[slot];
              if (key !== undefined) next[slot] = await seal(name, key);
            }
            if (earlier.length > 0) next.earlier = await Promise.all(earlier.map((key) => seal(name, key)));
          } catch {
            // The page holds them.
          }
        }
        await backend.put(`account:${name}`, next).catch(() => undefined);
      }),
    carry: (from, to) =>
      queued(async () => {
        const held = await find(from);
        const key = held.current ?? held.pending;
        if (key === undefined) return;
        await keep(to, 'carried', key, (record) => {
          record.shared = record.shared || held.shared;
          // Whoever has the address now may have no key: only they can say, until the move is done.
          if (!record.used && !record.expected) {
            record.expected = true;
            record.optional = true;
          }
        });
      }).catch(() => undefined),
    forget: (email) =>
      queued(async () => {
        const name = address(email);
        memory.delete(name);
        await backend.put(`account:${name}`, { used: false, shared: false } satisfies Record_).catch(() => undefined);
      }),
    signedOut: () =>
      queued(async () => {
        memory.clear();
      }),
  };
}

/** Records kept in the page, for a browser with no storage and for tests. */
export function memoryBackend(): SecretKeyBackend {
  const held = new Map<string, unknown>();
  return {
    get: async (name) => held.get(name),
    put: async (name, value) => {
      held.set(name, value);
    },
    add: async (name, value) => {
      if (!held.has(name)) held.set(name, value);
      return held.get(name);
    },
  };
}

function indexedDbBackend(factory: IDBFactory): SecretKeyBackend {
  const open = () =>
    new Promise<IDBDatabase>((resolve, reject) => {
      const request = factory.open(DATABASE, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error('the storage is blocked'));
    });
  /** One transaction; resolves once it has committed, with what `step`'s request gave. */
  const run = async (mode: IDBTransactionMode, step: (store: IDBObjectStore) => IDBRequest): Promise<unknown> => {
    const db = await open();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, mode);
        const request = step(tx.objectStore(STORE));
        tx.oncomplete = () => resolve(request.result);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  };
  return {
    get: (name) => run('readonly', (store) => store.get(name)),
    put: async (name, value) => {
      await run('readwrite', (store) => store.put(value, name));
    },
    add: async (name, value) => {
      try {
        await run('readwrite', (store) => store.add(value, name));
        return value;
      } catch (error) {
        const held = await run('readonly', (store) => store.get(name));
        if (held === undefined) throw error;
        return held;
      }
    },
  };
}

/** The web vault's own. */
export const secretKeys: SecretKeyStore = createSecretKeyStore(
  typeof indexedDB === 'undefined' ? memoryBackend() : indexedDbBackend(indexedDB),
);
