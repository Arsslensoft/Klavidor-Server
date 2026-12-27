// Writes to an account's keys whose outcome this browser doesn't know, so that the sign-in can
// still say so after the session ended. A note is made before such a write is sent, goes with its
// answer, and otherwise stays until a sign-in of that address shows what happened. Kept by address
// (the server is this page's origin) with the time the write was sent; it holds no key.
const PREFIX = 'kemlock.unsure.';

/**
 * How long after a write was sent an answer that goes without it says nothing of whether it was
 * carried out: it may still be on its way.
 */
export const SETTLE_AFTER_MS = 10 * 60_000;

export const UNSURE = ['vaultKey', 'vaultKeyPlain', 'password', 'secretKey', 'kit', 'account'] as const;
export type Unsure = (typeof UNSURE)[number];

export interface UnsureNotes {
  /** Notes the write about to be sent. The returned step puts back what was noted before: for a refusal. */
  raise(email: string, what: Unsure): () => void;
  clear(email: string): void;
  all(): Array<{ email: string; what: Unsure }>;
}

export interface SettlingNotes extends UnsureNotes {
  /**
   * A sign-in of the address opened the vault: the note goes if its write was sent long enough ago,
   * or if signing in at all shows it was carried out (an account that was made).
   */
  settle(email: string): void;
  /** A Secret Key that was waiting opened the account: its write was carried out. */
  proven(email: string): void;
}

const address = (email: string) => email.trim().toLowerCase();

function put(email: string, what: string | null): void {
  try {
    if (what === null) localStorage.removeItem(PREFIX + address(email));
    else localStorage.setItem(PREFIX + address(email), what);
  } catch {
    // A browser that keeps nothing says it on the screen only.
  }
}

function read(email: string): string | null {
  try {
    return localStorage.getItem(PREFIX + address(email));
  } catch {
    return null;
  }
}

/** A stored note: what was sent, and when. */
function parsed(value: string | null): { what: Unsure; sentAt: number } | undefined {
  const [name, at] = value?.split(' ') ?? [];
  const what = UNSURE.find((known) => known === name);
  return what ? { what, sentAt: Number(at) || 0 } : undefined;
}

export const unsureNotes: SettlingNotes = {
  raise: (email, what) => {
    const before = read(email);
    put(email, `${what} ${Date.now()}`);
    return () => put(email, before);
  },
  clear: (email) => put(email, null),
  all: () => {
    const found: Array<{ email: string; what: Unsure }> = [];
    try {
      for (let index = 0; index < localStorage.length; index += 1) {
        const key = localStorage.key(index);
        if (!key?.startsWith(PREFIX)) continue;
        const note = parsed(localStorage.getItem(key));
        if (note) found.push({ email: key.slice(PREFIX.length), what: note.what });
      }
    } catch {
      // Nothing to show.
    }
    return found;
  },
  settle: (email) => {
    const note = parsed(read(email));
    if (note && (note.what === 'account' || Date.now() - note.sentAt >= SETTLE_AFTER_MS)) put(email, null);
  },
  proven: (email) => {
    const what = parsed(read(email))?.what;
    if (what === 'vaultKey' || what === 'secretKey' || what === 'account') put(email, null);
  },
};

/** A sign-in that opens the vault settles its address's note, if enough time has passed. */
export function clearUnsureOnSignIn(
  session: {
    getState: () => { status: string; email?: string | null | undefined };
    subscribe: (listener: () => void) => unknown;
  },
  notes: Pick<SettlingNotes, 'settle'> = unsureNotes,
): void {
  let before = session.getState().status;
  // Signed in, the vault not open yet. A reload's session was never signed out here.
  let signingIn = false;
  session.subscribe(() => {
    const { status, email } = session.getState();
    if (status === 'signed-out') signingIn = false;
    else if (before === 'signed-out') signingIn = true;
    before = status;
    if (signingIn && status === 'unlocked' && email) {
      signingIn = false;
      notes.settle(email);
    }
  });
}
