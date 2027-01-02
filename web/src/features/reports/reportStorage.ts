// What the Security page keeps in this browser: the dismissals of items the person may not edit
// (localDismissals.ts) and the breach hits of the last visit (listHits.ts). Both name items by what
// is wrong with them, which is read from the vault, so they are stored sealed by the worker under the
// account's user key (`sealLocal`), and nothing is read from them while the vault is locked.
//
// Earlier versions stored both in the clear; those values are sealed and removed at the first sync.
import { withKeys } from '@/local/gate';
import { type Reseal, registerLocalStore } from '@/local/registry';
import type { LocalSeal } from '@/spaces/anchors';

const NAMES = ['dismissals', 'hits'] as const;
type Name = (typeof NAMES)[number];

/** The key the value was stored under in the clear, which also names it to the code that reads it. */
const plainKey = (name: Name, account: string) => `kemlock.reports.${name}.${account}`;
const sealedKey = (name: Name, account: string) => `klavidor.reports.sealed.${name}.${account}`;
const labelOf = (name: Name, account: string) => `reports/${name}/${account}`;

export type BrowserStore = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

/** The opened values of one account, read and written like a `Storage`. */
export interface ReportStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  /** Resolves once what was set is sealed and stored, or could not be. */
  settled(): Promise<void>;
}

function browserStorage(): BrowserStore | undefined {
  try {
    return window.localStorage;
  } catch {
    return undefined;
  }
}

function read(storage: BrowserStore | undefined, key: string): string | null {
  try {
    return storage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

/** Seals what an earlier version stored in the clear and removes it. Nothing to do costs nothing. */
export async function sealReportStorage(account: string, seal: LocalSeal, storage: BrowserStore | undefined = browserStorage()): Promise<void> {
  for (const name of NAMES) {
    const plain = read(storage, plainKey(name, account));
    if (plain === null || !storage) continue;
    try {
      await withKeys(account, async () => {
        // A sealed value is the later one.
        if (read(storage, sealedKey(name, account)) === null) {
          storage.setItem(sealedKey(name, account), await seal.sealLocal(labelOf(name, account), plain));
        }
        storage.removeItem(plainKey(name, account));
      });
    } catch {
      // Locked, or storage refused: the value stays and the next time tries again.
    }
  }
}

export async function openReportStorage(account: string, seal: LocalSeal, storage: BrowserStore | undefined = browserStorage()): Promise<ReportStorage> {
  await sealReportStorage(account, seal, storage);
  const values = new Map<string, string>();
  for (const name of NAMES) {
    const sealed = read(storage, sealedKey(name, account));
    if (sealed === null) {
      // Still in the clear only where it could not be sealed just now.
      const plain = read(storage, plainKey(name, account));
      if (plain !== null) values.set(plainKey(name, account), plain);
      continue;
    }
    try {
      values.set(plainKey(name, account), await withKeys(account, () => seal.openLocal(labelOf(name, account), sealed)));
    } catch {
      // Sealed under keys that are gone, or damaged: as if nothing was kept.
    }
  }
  let tail: Promise<void> = Promise.resolve();
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem(key, value) {
      values.set(key, value);
      const name = NAMES.find((candidate) => plainKey(candidate, account) === key);
      if (!name || !storage) return;
      tail = tail
        .then(() =>
          withKeys(account, async () => {
            storage.setItem(sealedKey(name, account), await seal.sealLocal(labelOf(name, account), value));
          }),
        )
        // Not stored: what was set holds for this page only.
        .catch(() => undefined);
    },
    settled: () => tail,
  };
}

/** For a replacement of the account's keys (`local/registry.ts`). */
export async function resealReportStorage(account: string, reseal: Reseal, storage: BrowserStore | undefined = browserStorage()): Promise<void> {
  for (const name of NAMES) {
    const sealed = read(storage, sealedKey(name, account));
    if (sealed === null) continue;
    try {
      storage?.setItem(sealedKey(name, account), await reseal(labelOf(name, account), sealed));
    } catch {
      // Doesn't open now: left as it is.
    }
  }
}

registerLocalStore({
  name: 'report-state',
  resealAll: (account, reseal) => resealReportStorage(account, reseal),
});
