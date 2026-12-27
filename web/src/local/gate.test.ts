// The gate before what this browser keeps sealed: what may run at the same time as what.
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { KeyMark } from './gate';

/** Web Locks as far as the gate asks: one holder of a name at a time, in the order asked. */
function fakeLocks() {
  const tails = new Map<string, Promise<unknown>>();
  return {
    request(name: string, options: unknown, run?: () => unknown): Promise<unknown> {
      const held = (typeof options === 'function' ? options : run) as () => unknown;
      const next = (tails.get(name) ?? Promise.resolve()).catch(() => undefined).then(held);
      tails.set(name, next);
      return next;
    },
  };
}

const A = 'account';

/** A tab holding `held`, in a browser that last said `said`, against a server that has `served`. */
async function unlocked(held: KeyMark, said: KeyMark, served: KeyMark) {
  vi.resetModules();
  const gate = await import('./gate');
  const marks = [said];
  const behind = vi.fn();
  gate.setKeyWatch({
    held: async () => held.version,
    identify: async () => held.id!,
    served: async () => served,
    marked: async () => marks.at(-1),
    mark: async (_account, keys) => void marks.push(keys),
    behind,
  });
  return { gate, marks, behind };
}

/** A tab of the browser: its own copy of the module, sharing the browser's locks. */
async function tab() {
  vi.resetModules();
  return import('./gate');
}

afterEach(() => vi.unstubAllGlobals());

describe('finishing a key replacement', () => {
  it('holds the keys alone, so no other tab writes meanwhile', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() });
    const one = await tab();
    const other = await tab();
    const order: string[] = [];
    let release!: () => void;
    one.setResealFinisher(async () => async () => {
      order.push('finishing');
      await new Promise<void>((resolve) => (release = resolve));
      order.push('finished');
    });
    other.setKeyWatch({
      held: async () => 2,
      marked: async () => undefined,
      mark: async () => undefined,
      behind: () => undefined,
    });

    const first = one.localReady(A);
    await vi.waitFor(() => expect(order).toEqual(['finishing']));
    const write = other.withKeys(A, async () => void order.push('write'));
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(order).toEqual(['finishing']);

    release();
    await Promise.all([first, write]);
    expect(order).toEqual(['finishing', 'finished', 'write']);
  });
});

describe('a browser that can write nothing', () => {
  const full = async () => {
    throw new Error('quota');
  };

  it('still reads what it keeps', async () => {
    const gate = await tab();
    const mark = vi.fn(full);
    gate.setKeyWatch({ held: async () => 2, marked: async () => ({ version: 1 }), mark, behind: () => undefined });
    await expect(gate.withKeys(A, async () => 'kept')).resolves.toBe('kept');
    expect(mark).toHaveBeenCalled();
  });

  it('writes no version that is already said', async () => {
    const gate = await tab();
    const mark = vi.fn(full);
    gate.setKeyWatch({ held: async () => 2, marked: async () => ({ version: 2 }), mark, behind: () => undefined });
    await gate.withKeys(A, async () => undefined);
    expect(mark).not.toHaveBeenCalled();
  });

  it('still reads where the version said cannot be read either', async () => {
    const gate = await tab();
    gate.setKeyWatch({ held: async () => 2, marked: full, mark: full, behind: () => undefined });
    await expect(gate.withKeys(A, async () => 'kept')).resolves.toBe('kept');
  });
});

describe('keys that come with nothing to tell their set by', () => {
  it('are unchecked where the set said for that version has a fingerprint', async () => {
    const gate = await tab();
    const mark = vi.fn(async () => undefined);
    gate.setKeyWatch({
      held: async () => 2,
      identify: async () => {
        throw new Error('no private keys');
      },
      marked: async () => ({ version: 2, id: 'two' }),
      mark,
      behind: () => undefined,
    });
    await gate.checkKeys(A);
    expect(gate.keysStanding()).toEqual({ state: 'unchecked', account: A });
    const run = vi.fn(async () => 'kept');
    await expect(gate.withKeys(A, run)).rejects.toBeInstanceOf(gate.UnnamedKeysError);
    expect(run).not.toHaveBeenCalled();
    expect(mark).not.toHaveBeenCalled();
  });
});

describe('a browser that cannot read what was said', () => {
  const unreadable = async (): Promise<KeyMark | undefined> => {
    throw new Error('the database did not open');
  };

  it('writes nothing over it and takes no keys for the first seen', async () => {
    const gate = await tab();
    const mark = vi.fn(async () => undefined);
    gate.setKeyWatch({ held: async () => 2, marked: unreadable, mark, behind: () => undefined });
    await gate.checkKeys(A);
    expect(gate.keysStanding()).toEqual({ state: 'clear' });
    await expect(gate.withKeys(A, async () => 'kept')).resolves.toBe('kept');
    await gate.replacingKeys(A, 3, async () => undefined);
    expect(mark).not.toHaveBeenCalled();
    expect(gate.firstKeys()).toBeUndefined();
  });

  it('reads it again where the first try failed', async () => {
    const gate = await tab();
    const marked = vi.fn(async (): Promise<KeyMark | undefined> => ({ version: 2, id: 'two' }));
    marked.mockImplementationOnce(unreadable);
    const mark = vi.fn(async () => undefined);
    gate.setKeyWatch({
      held: async () => 1,
      identify: async () => 'one',
      served: async () => ({ version: 1, id: 'one' }),
      marked,
      mark,
      behind: () => undefined,
    });
    await expect(gate.withKeys(A, async () => 'kept')).rejects.toBeInstanceOf(gate.RolledBackKeysError);
    expect(mark).not.toHaveBeenCalled();
  });
});

describe('a browser that cannot write what the person accepted', () => {
  /** A browser that says `said` and takes nothing new. */
  async function full(held: KeyMark, said: { now: KeyMark }, served: KeyMark) {
    vi.resetModules();
    const gate = await import('./gate');
    const behind = vi.fn();
    const ask = vi.fn(async () => served);
    gate.setKeyWatch({
      held: async () => held.version,
      identify: async () => held.id!,
      served: ask,
      marked: async () => said.now,
      mark: async () => Promise.reject(new Error('no room')),
      behind,
    });
    return { gate, behind, ask };
  }

  it('keeps reading with the older keys once the person said so', async () => {
    const mine = { version: 1, id: 'one' };
    const { gate, behind, ask } = await full(mine, { now: { version: 2, id: 'two' } }, mine);
    await expect(gate.withKeys(A, async () => 'read')).rejects.toBeInstanceOf(gate.RolledBackKeysError);
    await gate.acceptOlderKeys();
    expect(await gate.withKeys(A, async () => 'read')).toBe('read');
    expect(await gate.withKeys(A, async () => 'again')).toBe('again');
    expect(ask).toHaveBeenCalledOnce();
    expect(behind).not.toHaveBeenCalled();
  });

  it('but not once another tab has said other keys', async () => {
    const mine = { version: 1, id: 'one' };
    const said = { now: { version: 2, id: 'two' } };
    const { gate, behind } = await full(mine, said, mine);
    await expect(gate.withKeys(A, async () => 'read')).rejects.toBeInstanceOf(gate.RolledBackKeysError);
    await gate.acceptOlderKeys();
    await gate.withKeys(A, async () => 'read');
    said.now = { version: 3, id: 'three' };
    await expect(gate.withKeys(A, async () => 'read')).rejects.toBeInstanceOf(gate.StaleKeysError);
    expect(behind).toHaveBeenCalledOnce();
  });
});

describe('a tab that opens with keys other than those said', () => {
  const old = { version: 1, id: 'first' };
  const replaced = { version: 2, id: 'second' };

  it('locks where the server has moved on, and says nothing', async () => {
    const { gate, marks, behind } = await unlocked(old, replaced, replaced);
    await expect(gate.withKeys(A, async () => 'kept')).rejects.toThrow('the account keys were replaced');
    expect(behind).toHaveBeenCalled();
    expect(marks).toEqual([replaced]);
  });

  it('locks before the screens are cleared to show the vault', async () => {
    const { gate, behind } = await unlocked(old, replaced, replaced);
    const standingAtLock: string[] = [];
    behind.mockImplementation(() => void standingAtLock.push(gate.keysStanding().state));
    await gate.checkKeys(A);
    expect(standingAtLock).toEqual(['checking']);
  });

  it('stops and says nothing where the server has the older ones too', async () => {
    const { gate, marks, behind } = await unlocked(old, replaced, old);
    const run = vi.fn(async () => 'kept');
    await expect(gate.withKeys(A, run)).rejects.toBeInstanceOf(gate.RolledBackKeysError);
    expect(run).not.toHaveBeenCalled();
    expect(behind).not.toHaveBeenCalled();
    expect(marks).toEqual([replaced]);
    expect(gate.keysStanding()).toEqual({ state: 'back', account: A, held: old, seen: replaced });
  });

  it('lowers what is said on the person’s word only', async () => {
    const { gate, marks } = await unlocked(old, replaced, old);
    await gate.checkKeys(A);
    expect(marks).toEqual([replaced]);
    await gate.acceptOlderKeys();
    expect(marks.at(-1)).toEqual(old);
    expect(gate.keysStanding()).toEqual({ state: 'clear' });
    await expect(gate.withKeys(A, async () => 'kept')).resolves.toBe('kept');
  });

  it('stops on another set of the same version', async () => {
    const other = { version: 2, id: 'third' };
    const { gate, marks } = await unlocked(other, replaced, other);
    await expect(gate.withKeys(A, async () => 'kept')).rejects.toBeInstanceOf(gate.RolledBackKeysError);
    expect(marks).toEqual([replaced]);
  });

  it('tells two sets of the same version apart', async () => {
    const other = { version: 2, id: 'third' };
    const { gate, behind } = await unlocked(replaced, other, other);
    await expect(gate.withKeys(A, async () => 'kept')).rejects.toThrow('the account keys were replaced');
    expect(behind).toHaveBeenCalled();
  });

  it('says newer keys the server bears out, without asking the person', async () => {
    const { gate, marks } = await unlocked(replaced, old, replaced);
    await gate.checkKeys(A);
    expect(gate.keysStanding()).toEqual({ state: 'clear' });
    expect(marks.at(-1)).toEqual(replaced);
  });
});

/** A tab of one browser, which says into `marks` and asks a server through `served`. */
async function opened(held: KeyMark, marks: KeyMark[], served: () => Promise<KeyMark>) {
  const gate = await tab();
  const behind = vi.fn();
  gate.setKeyWatch({
    held: async () => held.version,
    identify: async () => held.id!,
    served,
    marked: async () => marks.at(-1),
    mark: async (_account, keys) => void marks.push(keys),
    behind,
  });
  return { gate, behind };
}

const older = { version: 1, id: 'first' };
const newer = { version: 2, id: 'second' };

describe('a tab left open since before a server restore', () => {
  it('locks itself, and never the tab that has the right keys', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() });
    const marks: KeyMark[] = [];
    let current = newer;
    const served = async () => current;
    const stale = await opened(newer, marks, served);
    await stale.gate.localReady(A);
    current = older;
    const right = await opened(older, marks, served);
    await right.gate.checkKeys(A);
    await right.gate.acceptOlderKeys();
    await expect(right.gate.withKeys(A, async () => 'kept')).resolves.toBe('kept');

    await expect(stale.gate.withKeys(A, async () => 'kept')).rejects.toThrow('the account keys were replaced');
    expect(stale.behind).toHaveBeenCalled();
    expect(marks.at(-1)).toEqual(older);
    await expect(right.gate.withKeys(A, async () => 'kept')).resolves.toBe('kept');
    expect(right.behind).not.toHaveBeenCalled();
  });

  it('says and reads nothing while the server cannot be asked', async () => {
    const marks = [older];
    const { gate, behind } = await opened(newer, marks, async () => {
      throw new Error('offline');
    });
    const run = vi.fn(async () => 'kept');
    await expect(gate.withKeys(A, run)).rejects.toThrow('offline');
    expect(run).not.toHaveBeenCalled();
    expect(behind).not.toHaveBeenCalled();
    expect(marks).toEqual([older]);
  });

  it('stays off the stores where another tab has spoken since it looked', async () => {
    const gate = await tab();
    let looks = 0;
    const behind = vi.fn();
    gate.setKeyWatch({
      held: async () => newer.version,
      identify: async () => newer.id,
      marked: async () => (++looks < 3 ? newer : older),
      mark: async () => undefined,
      behind,
    });
    const run = vi.fn(async () => 'kept');
    await expect(gate.withKeys(A, run)).rejects.toThrow('the account keys were replaced');
    expect(run).not.toHaveBeenCalled();
  });
});

describe('what is waited for before the stores', () => {
  afterEach(() => vi.useRealTimers());

  it('gives up on a server that does not say whose keys are current, with no lock held', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() });
    const marks = [newer];
    const waiting = await opened(older, marks, () => new Promise<KeyMark>(() => undefined));
    const other = await opened(newer, marks, async () => newer);
    vi.useFakeTimers();
    const gaveUp = expect(waiting.gate.withKeys(A, async () => 'kept')).rejects.toThrow('the server did not answer');
    await vi.advanceTimersByTimeAsync(0);
    await expect(other.gate.withKeys(A, async () => 'kept')).resolves.toBe('kept');
    await vi.advanceTimersByTimeAsync(waiting.gate.ASK_SERVER_MS);
    await gaveUp;
  });

  it('asks again where something was said while it asked', async () => {
    const third = { version: 3, id: 'third' };
    const marks: KeyMark[] = [newer];
    let asked = 0;
    const { gate, behind } = await opened(older, marks, async () => {
      if (++asked > 1) return third;
      marks.push(third);
      return older;
    });
    await expect(gate.withKeys(A, async () => 'kept')).rejects.toThrow('the account keys were replaced');
    expect(asked).toBe(2);
    expect(behind).toHaveBeenCalled();
    expect(marks.at(-1)).toEqual(third);
  });

  it('holds no lock while what finishes a replacement is fetched', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() });
    const slow = await tab();
    const other = await tab();
    slow.setResealFinisher(() => new Promise(() => undefined));
    other.setKeyWatch({
      held: async () => 2,
      marked: async () => undefined,
      mark: async () => undefined,
      behind: () => undefined,
    });
    void slow.localReady(A);
    await expect(other.withKeys(A, async () => 'kept')).resolves.toBe('kept');
  });
});
