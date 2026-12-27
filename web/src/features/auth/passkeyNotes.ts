// What a passkey sign-in has to say on the screen that comes after it. Held by the page only: a
// reload forgets it.

/** Why a passkey signed in without opening the vault. */
export type PasskeyNotOpened = 'secretKeyNeeded' | 'oldCopyRefused' | 'notCompared' | 'keysMismatch';

/** What became of an old copy that opened the vault; `uncompared` where nothing vouched for it. */
export type OldCopy = 'renewed' | 'kept' | 'uncompared';

let notOpened: PasskeyNotOpened | undefined;
/** An older copy of the vault key opened the vault: whether a new one took its place. */
let oldCopy: OldCopy | undefined;
/** Counted up at each change of `oldCopy`, or of what is written down about it. */
let changes = 0;
const listeners = new Set<() => void>();

export const passkeyNotes = {
  notOpened: () => notOpened,
  setNotOpened: (reason: PasskeyNotOpened | undefined) => {
    notOpened = reason;
  },
  /** The vault was opened by other means: only a refused old copy is still worth saying. */
  openedAnotherWay: () => {
    if (notOpened !== 'oldCopyRefused') notOpened = undefined;
  },
  /** Replacing the vault key is offered once after an older copy opened the vault. */
  oldCopy: () => oldCopy,
  /** Also said when the note was taken back elsewhere, as after a replacement of the vault key. */
  setOldCopy: (value: OldCopy | undefined) => {
    oldCopy = value;
    changes += 1;
    for (const listener of listeners) listener();
  },
  subscribe: (listener: () => void) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },
  changes: () => changes,
};
