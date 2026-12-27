// The half of a tab's reload copy that this browser does not keep. The copy of the root key the
// worker seals under the tab's own key (./persistence.ts) is sealed once more under a key made
// from 32 random bytes that are only ever in this page's memory and on the server. The server keeps
// them for three minutes, for this device and session, hands them out once, and drops them at
// sign-out; the open page asks for another three minutes every 45 seconds and drops them at lock.
//
// So the files of a browser closed with the vault open hold nothing that opens the vault once those
// minutes are over. Where the server has no share to give, the vault is unlocked as usual.
import type { Api } from '@/api/client';
import { decodeB64, encodeB64, utf8 } from '@/lib/b64url';

const PATH = '/kem/v1/session/reload-share';
const INFO = 'kemlock/v1/reload-share';
const NONCE_LEN = 12;

/** How often an open page asks the server to keep its share. */
export const RELOAD_SHARE_RENEW_MS = 45_000;

export interface ReloadShare {
  /** Seals `copy` under a fresh share and leaves the share with the server; rejects where it can't. */
  seal(copy: Uint8Array): Promise<string>;
  /** Takes the share back and opens what `seal` gave; rejects where the server has none. */
  open(sealed: string): Promise<Uint8Array>;
  /** Asks the server to keep the share a while longer. Never rejects. */
  renew(): Promise<void>;
  /**
   * The vault is shut: the share goes, here and on the server. With `everLeft`, the server is asked
   * to drop it even where this page left none, as after a restore that gave up. Never rejects.
   */
  drop(everLeft?: boolean): Promise<void>;
  /** The session is over, and the server drops the share with it. */
  forget(): void;
}

async function keyOf(share: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', share as Uint8Array<ArrayBuffer>, 'HKDF', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(INFO) as Uint8Array<ArrayBuffer> },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export function createReloadShare(api: Pick<Api, 'request' | 'send'>): ReloadShare {
  let held: Uint8Array | undefined;
  /** Counts the drops: what was started before one leaves nothing behind it. */
  let drops = 0;
  /** A share this page sent that it has not asked the server to drop. */
  let left = false;
  // One write at a time, in the order asked: a renewal on its way when the vault is shut must not
  // reach the server after the drop.
  let last: Promise<unknown> = Promise.resolve();
  const inTurn = (write: () => Promise<void>): Promise<void> => {
    const next = last.then(write);
    last = next.catch(() => undefined);
    return next;
  };
  /** Sends the share, unless one was dropped since `asked`; says whether it did. */
  async function leave(share: Uint8Array, asked: number): Promise<boolean> {
    let sent = false;
    await inTurn(async () => {
      if (asked !== drops) return;
      left = true;
      await api.send({ method: 'PUT', path: PATH, body: { share: encodeB64(share) } });
      sent = true;
    });
    return sent && asked === drops;
  }

  return {
    async seal(copy) {
      const asked = drops;
      const share = crypto.getRandomValues(new Uint8Array(32));
      const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
      const sealed = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: nonce },
          await keyOf(share),
          copy as Uint8Array<ArrayBuffer>,
        ),
      );
      if (!(await leave(share, asked))) throw new Error('the vault was shut meanwhile');
      held = share;
      const out = new Uint8Array(NONCE_LEN + sealed.length);
      out.set(nonce, 0);
      out.set(sealed, NONCE_LEN);
      return encodeB64(out);
    },
    async open(sealed) {
      const asked = drops;
      const answer = await api.request<{ share: string }>({ method: 'GET', path: PATH });
      const share = decodeB64(answer.share);
      // Put back at once, so that a second reload that comes straight after finds it too.
      await leave(share, asked).catch(() => undefined);
      if (asked === drops) held = share;
      const bytes = decodeB64(sealed) as Uint8Array<ArrayBuffer>;
      return new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: bytes.slice(0, NONCE_LEN) },
          await keyOf(share),
          bytes.slice(NONCE_LEN),
        ),
      );
    },
    async renew() {
      if (held) await leave(held, drops).catch(() => undefined);
    },
    async drop(everLeft = false) {
      drops += 1;
      held = undefined;
      if (!left && !everLeft) return;
      left = false;
      await inTurn(() => api.send({ method: 'DELETE', path: PATH })).catch(() => undefined);
    },
    forget() {
      drops += 1;
      held = undefined;
      left = false;
    },
  };
}
