// The passkeys this browser has seen with a version 2 copy of the vault key (docs/crypto.md, "The
// passkey PRF wrap of the root key"). From then on an older copy of the same passkey is refused. Kept
// by credential id, which names a passkey and nothing about its owner.
import { encodeB64 } from './b64url';

const PREFIX = 'kemlock.prfWrap2.';

export interface WrapMarks {
  has(credentialId: Uint8Array): boolean;
  note(credentialId: Uint8Array): void;
}

export const wrapMarks: WrapMarks = {
  has: (credentialId) => {
    try {
      return localStorage.getItem(PREFIX + encodeB64(credentialId)) !== null;
    } catch {
      return false;
    }
  },
  note: (credentialId) => {
    try {
      localStorage.setItem(PREFIX + encodeB64(credentialId), '2');
    } catch {
      // A browser that keeps nothing remembers nothing.
    }
  },
};

// That an older copy of the vault key once opened an account's vault here: somebody may have a copy
// of its keys, until a replacement of the vault key has finished. Kept by account id (the server is
// this page's origin).
const OLD_COPY = 'kemlock.oldPasskeyCopy.';

export interface CopyNotes {
  has(userId: string): boolean;
  note(userId: string): void;
  clear(userId: string): void;
}

export const oldCopyNotes: CopyNotes = {
  has: (userId) => {
    try {
      return localStorage.getItem(OLD_COPY + userId) !== null;
    } catch {
      return false;
    }
  },
  note: (userId) => {
    try {
      localStorage.setItem(OLD_COPY + userId, '1');
    } catch {
      // Then only this page's own banner says it.
    }
  },
  clear: (userId) => {
    try {
      localStorage.removeItem(OLD_COPY + userId);
    } catch {
      // A note that stays asks for one more replacement, no worse.
    }
  },
};

