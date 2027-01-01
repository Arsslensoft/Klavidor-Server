// Keeping the vault open across a reload of the tab. No React in here, so it is tested with fakes.
//
//   keepRootSealed: whenever the vault opens, by any road (password, passkey, Recovery Kit, device
//                   approval, single sign-on, a new account), the worker seals the root key under
//                   this tab's own non-extractable key (never the trusted-device key: src/app/tabKey.ts
//                   deletes it once the tab has been silent for longer than a reload takes), that
//                   copy is sealed once more under a share only the server keeps, for minutes
//                   (src/app/reloadShare.ts), and the result goes into the tab's storage. One
//                   subscription to the session covers every unlock path;
//   restoreSession: at start, before the router decides where a page may go, takes back the tokens
//                   and, if a sealed copy is there, opens it and opens the vault with it.
//
// The sealed blob opens only with this browser's tab key and the server's share, for this tab,
// account, device and key version. That binds the copy to them; it is no barrier to a script that
// runs in the page, which can ask the worker for what the page can. If the blob does not open (the
// browser's key was reset, the server has no share any more, the key version moved on, the blob is
// damaged, the server is out of reach) the copy is dropped and the vault stays shut: the master
// password opens it. A shut vault is the safe failure, never a signed-out one, unless the server
// itself says the session is over.
import type { Api } from '@/api/client';
import { RELOAD_SHARE_RENEW_MS, type ReloadShare } from '@/app/reloadShare';
import type { Session } from '@/app/session';
import type { CryptoPort } from '@/crypto-port';
import { openWithRoot } from '@/features/auth/openWithRoot';

export interface PersistenceDeps {
  session: Session;
  /** Where a restore gets the key version and the sealed private keys from. */
  api: Pick<Api, 'accountKeys'>;
  crypto: Pick<CryptoPort, 'deviceCopySeal' | 'deviceCopyOpen' | 'ownKeyVersion' | 'unlockWithRoot' | 'release' | 'lock'>;
  /** The server's half of the copy. */
  share: ReloadShare;
  /**
   * Marks the restored tab as open (its key stamped, its lock held), called as soon as the restore has
   * opened its tokens and before the network call that follows, so a slow server does not leave the
   * tab's key to another page's cleanup.
   */
  claimTab?: ((tabId: string) => Promise<void>) | undefined;
}

/**
 * Makes this tab's reload copy of the open vault's root key, of `keyVersion`, unless the vault was
 * shut or another account opened while it was being made. Rejects where it can't be made.
 */
export async function keepReloadCopy(
  { session, crypto, share }: Pick<PersistenceDeps, 'session' | 'crypto' | 'share'>,
  keyVersion: number,
): Promise<void> {
  const { userId, deviceId } = session.getState();
  if (!userId || !deviceId) return;
  const tabId = session.tabId();
  const copy = await crypto.deviceCopySeal(userId, deviceId, keyVersion, tabId);
  const sealed = await share.seal(copy);
  const now = session.getState();
  if (now.status !== 'unlocked' || now.userId !== userId || now.deviceId !== deviceId || session.currentTab() !== tabId) {
    await share.drop();
    return;
  }
  session.sealedRoot.set({ sealed, keyVersion });
}

/** Seals the open vault's root key for this tab, unless it already is. Never throws. */
async function sealRoot(deps: PersistenceDeps): Promise<void> {
  const { session, crypto } = deps;
  const { userId, deviceId } = session.getState();
  if (!userId || !deviceId) return;
  // A restore opened the vault from a copy that is still there: nothing to redo.
  if (session.sealedRoot.get()) return;
  try {
    // The version of the keys the worker holds, which is what the copy wraps: never the server's word.
    const keyVersion = await crypto.ownKeyVersion();
    if (session.getState().status !== 'unlocked' || session.getState().userId !== userId) return;
    await keepReloadCopy(deps, keyVersion);
  } catch {
    // No copy, so a reload asks for the master password. That is the cost, not a failure.
  }
}

/**
 * Starts sealing a copy each time the vault opens, and keeps the server's share while it is open.
 * Returns the function that stops it.
 */
export function keepRootSealed(deps: PersistenceDeps): () => void {
  let previous = deps.session.getState().status;
  const renewing = setInterval(() => {
    if (deps.session.getState().status === 'unlocked' && deps.session.sealedRoot.get()) void deps.share.renew();
  }, RELOAD_SHARE_RENEW_MS);
  const stop = deps.session.subscribe(() => {
    const { status } = deps.session.getState();
    const before = previous;
    previous = status;
    if (status === 'unlocked' && before !== 'unlocked') void sealRoot(deps);
    else if (status === 'locked' && before === 'unlocked') void deps.share.drop();
    else if (status === 'signed-out') deps.share.forget();
  });
  return () => {
    clearInterval(renewing);
    stop();
  };
}

/** How long a restore may take before the vault is left shut and the page shows. */
export const RESTORE_TIMEOUT_MS = 5000;

/**
 * Brings back this tab's session: the tokens with the vault shut, then, when a sealed copy of the
 * root key is there, the open vault. Settles before the first page is chosen, and never later than
 * `timeoutMs`: a server that does not answer leaves the vault shut (the master password opens it),
 * and a restore that finishes after that cannot open it behind the person's back.
 */
export async function restoreSession(
  deps: PersistenceDeps,
  timeoutMs: number = RESTORE_TIMEOUT_MS,
): Promise<void> {
  let late = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<void>((resolve) => {
    timer = setTimeout(() => {
      late = true;
      // The copy is not trusted any more than a shut vault is: a reload asks for the password. The
      // server's share goes with it, where there is still a session to ask with.
      deps.session.sealedRoot.clear();
      if (deps.session.tokenStore.get()) void deps.share.drop(true);
      resolve();
    }, timeoutMs);
  });
  try {
    await Promise.race([restore(deps, () => late), limit]);
  } finally {
    clearTimeout(timer);
  }
}

async function restore(deps: PersistenceDeps, isLate: () => boolean): Promise<void> {
  const { session, api, crypto, share } = deps;
  // Track any external session transition (manual unlock, lock, sign-out, new sign-in) so a late
  // restore never overwrites or locks a session the user already took over.
  let epoch = 0;
  const stopWatching = session.subscribe(() => {
    epoch += 1;
  });
  try {
    const beforeRestore = epoch;
    if (!(await session.restore())) return;
    if (isLate()) {
      // Only end the session if no newer transition happened while `restore()` was in flight.
      if (epoch === beforeRestore + 1 && session.getState().status === 'locked') {
        session.end();
      }
      return;
    }
    const afterRestore = epoch;
    const stale = () => isLate() || epoch !== afterRestore;

    const claimed = session.currentTab();
    if (claimed && deps.claimTab) await deps.claimTab(claimed).catch(() => undefined);
    if (stale()) return;

    const held = session.sealedRoot.get();
    if (!held) return;
    const { userId, deviceId } = session.getState();
    const tabId = session.currentTab();
    if (!userId || !deviceId || !tabId) return;

    let root: Uint8Array | undefined;
    try {
      // Also where an expired access token is refreshed; a refresh the server refuses ends the session.
      const keys = await api.accountKeys();
      if (stale()) return;

      const copy = await share.open(held.sealed);
      if (stale()) return;

      root = await crypto.deviceCopyOpen(userId, deviceId, held.keyVersion, copy, tabId);
      if (stale()) {
        await crypto.release(root).catch(() => undefined);
        root = undefined;
        return;
      }

      await openWithRoot(crypto, userId, root, held.keyVersion, keys);
      root = undefined;
    } catch {
      if (root) await crypto.release(root).catch(() => undefined);
      if (epoch === afterRestore) {
        session.sealedRoot.clear();
        void share.drop(true);
      }
      return;
    }

    if (stale()) {
      // Only lock the worker if the session is still the locked one we restored (i.e. the user has
      // NOT manually unlocked or started a new session after the restore timeout).
      if (epoch === afterRestore && session.getState().status === 'locked') {
        await crypto.lock().catch(() => undefined);
      }
      return;
    }
    session.unlocked({ restored: true });
  } finally {
    stopWatching();
  }
}
