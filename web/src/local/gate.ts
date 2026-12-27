// Nothing reads or writes what this browser keeps sealed before a key replacement that was cut
// short has been finished (`./resealJournal`): read too early, a value still under the old keys
// passes for one no key opens any more, and is dropped. Every such store waits here first. The app
// says what finishing is (`app/keyWiring.ts`); it runs once for each time the vault opens.
//
// Nor does a tab whose keys have been replaced, in this browser or elsewhere, read or write one:
// what it can't open it would take for dropped and drop, and what it seals nothing else would open.
// Each unlock and each replacement says which keys the browser is on now, in the clear: their
// version and public fingerprint. A tab that holds others of an older or the same version locks. A
// tab says newer keys only once the server has said they are the account's.
//
// What is said is never lowered on the server's word. Where the server now gives older keys than
// this browser saw, or others of the same version, as after a server restored from before a
// replacement, nothing kept sealed is read, written or dropped until the person chooses
// (`acceptOlderKeys`, or they lock or sign out).
//
// The server and the code that finishes a replacement are both asked for with no lock held: a slow
// one holds up no other tab.

/**
 * What is left to finish for `account`, or undefined where nothing is. Asked with no lock held, as
 * it may have code to download; what it answers runs with the keys held alone.
 */
type Finisher = (account: string) => Promise<(() => Promise<void>) | undefined>;

let finish: Finisher | undefined;
const runs = new Map<string, Promise<void>>();

/** Which keys: two sets can share a version number, after a server restore. */
export interface KeyMark {
  version: number;
  /** Their public fingerprint, where it can be told. */
  id?: string;
}

export interface KeyWatch {
  /**
   * The key version of the keys this tab holds for `account`; rejects while it holds none, and with
   * `OtherAccountError` where it is signed in as someone else.
   */
  held(account: string): Promise<number>;
  /** The fingerprint of those keys. */
  identify?(account: string): Promise<string>;
  /** The account's keys as the server has them now; rejects where it can't be asked. */
  served?(account: string): Promise<KeyMark>;
  /** The keys said last for `account` in this browser, by any tab. */
  marked(account: string): Promise<KeyMark | undefined>;
  mark(account: string, keys: KeyMark): Promise<void>;
  /** This tab's keys are not the browser's: it locks. */
  behind(): void;
}

/** The keys a tab holds, older than or other than those this browser saw last. */
export interface RolledBack {
  held: KeyMark;
  seen: KeyMark;
}

/** What the screens are told: whether the vault may be shown. */
export type KeysStanding =
  | { state: 'clear' }
  | { state: 'checking' }
  /** The keys differ from those seen and the server could not be asked which are current. */
  | { state: 'unchecked'; account: string }
  | ({ state: 'back'; account: string } & RolledBack);

const CLEAR: KeysStanding = { state: 'clear' };
let standing: KeysStanding = CLEAR;
/** The keys this browser saw for the first time, to be said once. */
let first: (KeyMark & { account: string }) | undefined;
const listeners = new Set<() => void>();

const tell = () => {
  for (const listener of listeners) listener();
};

function stand(next: KeysStanding): void {
  if (standing === next) return;
  standing = next;
  tell();
}

export const keysStanding = (): KeysStanding => standing;
export const firstKeys = (): (KeyMark & { account: string }) | undefined => first;

export function subscribeKeys(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function dismissFirstKeys(): void {
  first = undefined;
  tell();
}

/** The vault is shut: there is nothing to show or to choose. */
export function clearStanding(): void {
  stand(CLEAR);
}

/** A sealed store was asked for by a tab whose keys were replaced. */
export class StaleKeysError extends Error {
  constructor() {
    super('the account keys were replaced');
    this.name = 'StaleKeysError';
  }
}

/**
 * A sealed store was asked for one account while the tab is signed in as another: the keys held say
 * nothing of what is kept for the first, and must neither open nor drop it.
 */
export class OtherAccountError extends Error {
  constructor() {
    super('another account is signed in');
    this.name = 'OtherAccountError';
  }
}

/** The server went back to older keys, and the person has not said what to do about it. */
export class RolledBackKeysError extends Error {
  constructor() {
    super('the server went back to older keys');
    this.name = 'RolledBackKeysError';
  }
}

/** What came of looking at the keys a tab holds (`settle`). */
type Settled = 'done' | 'replaced' | 'none' | 'back' | 'unread';

/** The keys opened came with nothing to tell their set by, though the set said for them has a fingerprint. */
export class UnnamedKeysError extends Error {
  constructor() {
    super('the keys cannot be told apart from another set');
    this.name = 'UnnamedKeysError';
  }
}

/** How long the server is waited for when asked whose keys are current. */
export const ASK_SERVER_MS = 5000;

let watch: KeyWatch | undefined;
const claims = new Map<string, Promise<Settled>>();
/**
 * What was borne out for this unlock: `held` may be used though `seen` was said, by the server for
 * newer keys and by the person alone for older ones. It stands in for the mark where storage refused
 * that, and no longer once anything else is said.
 */
const borneOut = new Map<string, { held: KeyMark; seen: KeyMark }>();
/** The accounts that wait for the person's choice. */
const stopped = new Set<string>();

export function setKeyWatch(next: KeyWatch | undefined): void {
  watch = next;
  claims.clear();
  borneOut.clear();
  stopped.clear();
  first = undefined;
  stand(CLEAR);
}

export function setResealFinisher(run: Finisher | undefined): void {
  finish = run;
  runs.clear();
}

/** The vault opened again, under keys that may be new: the next access looks once more. */
export function resealAgain(): void {
  runs.clear();
  claims.clear();
  borneOut.clear();
  stopped.clear();
}

/** Writers share this lock; saying which keys the browser is on, and moving to them, hold it alone. */
async function underKeys<T>(account: string, mode: 'shared' | 'exclusive', run: () => Promise<T>): Promise<T> {
  const locks = typeof navigator === 'undefined' ? undefined : navigator.locks;
  return locks ? ((await locks.request(`kemlock-keys/${account}`, { mode }, run)) as T) : run();
}

const otherSet = (a: KeyMark, b: KeyMark) =>
  a.version === b.version && a.id !== undefined && b.id !== undefined && a.id !== b.id;

/** Whether `a` and `b` are not the same keys. */
const differ = (a: KeyMark, b: KeyMark) => a.version !== b.version || otherSet(a, b);

/** Whether `held` may be another set of the version `marked` says, with no way to tell. */
const nameless = (held: KeyMark, marked: KeyMark) =>
  held.id === undefined && marked.id !== undefined && held.version === marked.version;

/** Whether `held` are not the keys `marked` says: older ones, or another set of that version. */
const notThose = (held: KeyMark, marked: KeyMark) => held.version < marked.version || otherSet(held, marked);

const sameMark = (a: KeyMark, b: KeyMark) => a.version === b.version && a.id === b.id;

/** The keys this tab holds for `account`, or undefined while it holds none. */
async function holding(watching: KeyWatch, account: string): Promise<KeyMark | undefined> {
  // Another account's keys are not "no keys": a store would run with them.
  const none = (error: unknown): undefined => {
    if (error instanceof OtherAccountError) throw error;
    return undefined;
  };
  const version = await watching.held(account).catch(none);
  if (version === undefined) return undefined;
  const id = await watching.identify?.(account).catch(none);
  return id === undefined ? { version } : { version, id };
}

/** Rejects where the tab's keys are another account's: what doesn't open under them says nothing. */
export async function assertKeysOf(account: string): Promise<void> {
  if (watch) await holding(watch, account);
}

/** What is said could not be read, which is not the same as nothing said. */
const UNREAD = Symbol('unread');

/** The keys said last, read once more where the first try fails: a failure may pass. */
async function lastMark(watching: KeyWatch, account: string): Promise<KeyMark | undefined | typeof UNREAD> {
  try {
    return await watching.marked(account).catch(() => watching.marked(account));
  } catch {
    return UNREAD;
  }
}

/** Says it where storage takes it: the next access that finds another version says it again. */
const say = (watching: KeyWatch, account: string, keys: KeyMark) =>
  watching.mark(account, keys).catch(() => undefined);

/** `asked`, or a rejection once it has taken too long. */
function inTime<T>(asked: Promise<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('the server did not answer')), ASK_SERVER_MS);
    void asked.then(resolve, reject).finally(() => clearTimeout(timer));
  });
}

/**
 * Says which keys the tab holds, where that is news. Where they differ from those said last, only
 * the server knows whose are current: it is asked with no lock held, and for a few seconds only,
 * and its answer counts while what is said stays as it was when it was asked. `replaced` where it
 * names others, and nothing is said; `back` where it bears out older keys than those said, which
 * only the person may accept; `none` while the tab holds no keys; `unread` where what is said can't
 * be read, and nothing is written over it. A browser whose storage fails must still read what it
 * keeps, so that locks no tab.
 */
async function settle(watching: KeyWatch, account: string): Promise<Settled> {
  let answer: { seen: KeyMark; served: KeyMark } | undefined;
  for (;;) {
    const next = await underKeys<Settled | KeyMark>(account, 'exclusive', async () => {
      const held = await holding(watching, account);
      if (!held) return 'none';
      const marked = await lastMark(watching, account);
      if (marked === UNREAD) return 'unread';
      if (marked && nameless(held, marked)) throw new UnnamedKeysError();
      // Written only where it says something new: an unlock that changes nothing needs no room.
      if (marked?.version === held.version && (held.id === undefined || marked.id === held.id)) return 'done';
      // Lower than what was said, higher, or another set of that version: a tab left open since
      // before a replacement or a server restore, or keys fetched just before another tab's.
      if (marked && differ(held, marked)) {
        const borne = borneOut.get(account);
        if (borne && !differ(held, borne.held) && sameMark(marked, borne.seen)) return 'done';
        if (watching.served) {
          if (!answer || !sameMark(answer.seen, marked)) return marked;
          if (differ(held, answer.served)) return 'replaced';
        }
        if (notThose(held, marked)) {
          stopped.add(account);
          stand({ state: 'back', account, held, seen: marked });
          return 'back';
        }
        borneOut.set(account, { held, seen: marked });
      }
      await say(watching, account, held);
      if (!marked) {
        first = { account, ...held };
        tell();
      }
      return 'done';
    });
    if (typeof next === 'string') return next;
    answer = { seen: next, served: await inTime(watching.served!(account)) };
  }
}

/** Says, once for each unlock, that the browser is on the keys just opened. */
function claim(account: string): Promise<Settled> {
  const watching = watch;
  if (!watching) return Promise.resolve('done');
  if (stopped.has(account)) return Promise.reject(new RolledBackKeysError());
  let made = claims.get(account);
  if (!made) {
    made = settle(watching, account).then((said) => {
      if (said === 'back') throw new RolledBackKeysError();
      // Looked at again at the next access.
      if (said === 'none' || said === 'unread') claims.delete(account);
      return said;
    });
    claims.set(account, made);
    made.catch(() => claims.delete(account));
  }
  return made;
}

/**
 * Looks at the keys of a vault that has just opened, before anything of it is shown: `keysStanding`
 * says what came of it.
 */
export async function checkKeys(account: string): Promise<void> {
  const watching = watch;
  if (!watching) return;
  const checking: KeysStanding = { state: 'checking' };
  stand(checking);
  try {
    const said = await claim(account);
    // Locked before anything can be shown: clear standing opens the screens.
    if (said === 'replaced') watching.behind();
    if (standing === checking) stand(CLEAR);
  } catch (error) {
    // A vault shut or opened again meanwhile has its own check.
    if (standing !== checking) return;
    if (error instanceof OtherAccountError) stand(CLEAR);
    else stand({ state: 'unchecked', account });
  }
}

/**
 * The person's word that the older keys are to be used: the only thing that lowers what is said.
 * Only the keys that were shown to them.
 */
export async function acceptOlderKeys(): Promise<void> {
  const asked = standing;
  const watching = watch;
  if (!watching || asked.state !== 'back') return;
  const { account, held, seen } = asked;
  const taken = await underKeys(account, 'exclusive', async () => {
    const now = await holding(watching, account);
    const marked = await lastMark(watching, account);
    // Other keys are held, or another tab has said something since: they are asked afresh.
    if (!now || differ(now, held) || (marked !== UNREAD && marked && !sameMark(marked, seen))) return false;
    borneOut.set(account, { held: now, seen });
    // While it can't be read, the person's word stands in for the mark and nothing is written.
    if (marked !== UNREAD) await say(watching, account, now);
    return true;
  });
  stopped.delete(account);
  claims.delete(account);
  if (taken) stand(CLEAR);
  else await checkKeys(account);
}

/**
 * Resolves once nothing is left to finish for `account`; rejects where that couldn't be done.
 * Finishing holds the keys alone, as a replacement does: beside a tab that writes, the kept copy of
 * a value would go over what was written since. What finishes must not ask for `withKeys`.
 */
export async function localReady(account: string | undefined): Promise<void> {
  if (!account) return;
  await claim(account);
  if (!finish) return;
  let run = runs.get(account);
  if (!run) {
    run = finish(account).then((work) => (work ? underKeys(account, 'exclusive', work) : undefined));
    runs.set(account, run);
    run.catch(() => runs.delete(account));
  }
  return run;
}

/** Runs a read or a write of a sealed store, unless the browser has moved on from this tab's keys. */
export async function withKeys<T>(account: string | undefined, run: () => Promise<T>): Promise<T> {
  await localReady(account);
  const watching = watch;
  if (!watching || !account) return run();
  // With no keys nothing seals or opens anyway: the store says so itself.
  const said = async () => {
    const mark = await lastMark(watching, account);
    return mark === UNREAD ? undefined : mark;
  };
  const keys = () => Promise.all([holding(watching, account), said()] as const);
  const replaced = () => {
    watching.behind();
    return new StaleKeysError();
  };
  const known = (held: KeyMark | undefined, marked: KeyMark | undefined): boolean => {
    const borne = borneOut.get(account);
    return Boolean(borne && held && marked && !differ(held, borne.held) && sameMark(marked, borne.seen));
  };
  const [newer, last] = await keys();
  // Keys newer than any said: of a sign-in not yet counted as an unlock, or of a tab left open
  // since before a server restore, which must not speak over the tab that has the right ones.
  if (newer && last && newer.version > last.version && !known(newer, last)) {
    const settled = await settle(watching, account);
    if (settled === 'replaced') throw replaced();
    if (settled === 'back') throw new RolledBackKeysError();
  }
  return underKeys(account, 'shared', async () => {
    const [held, marked] = await keys();
    // Higher than what is said passes only where saying it failed: not where another tab has
    // said something since this one looked.
    const spoken = held && marked && last && held.version > marked.version && !sameMark(marked, last);
    if (held && marked && nameless(held, marked) && !known(held, marked)) throw new UnnamedKeysError();
    if (held && marked && !known(held, marked) && (notThose(held, marked) || spoken)) throw replaced();
    return run();
  });
}

/**
 * Runs a replacement's move to `version` with no other tab at the stores, and none with the old
 * keys after it. `run` must not ask for `withKeys`: it would wait for itself.
 */
export function replacingKeys<T>(account: string, version: number, run: () => Promise<T>): Promise<T> {
  const watching = watch;
  if (!watching) return run();
  return underKeys(account, 'exclusive', async () => {
    // The server has the new keys whether or not this is said. Never a lower version than was said,
    // and nothing where that can't be told.
    const marked = await lastMark(watching, account);
    const sayable = marked !== UNREAD && !(marked && version < marked.version);
    if (sayable) await say(watching, account, { version });
    const result = await run();
    // The worker holds the new keys now: their fingerprint tells them from another set of the
    // same version.
    // The replacement is made whether or not the tab is still this account's to ask.
    const held = await holding(watching, account).catch(() => undefined);
    if (sayable && held?.version === version) await say(watching, account, held);
    return result;
  });
}
