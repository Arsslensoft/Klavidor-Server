// What became of this browser's second device key (docs/crypto.md, "Device proofs"), for the pages
// to say. It holds nothing of the key.

import { useSyncExternalStore } from 'react';

import type { DeviceProofState } from '@/api/client';
import type { Session } from './session';

let state: DeviceProofState = 'ok';
const listeners = new Set<() => void>();

export const proofState = {
  get: (): DeviceProofState => state,
  set(next: DeviceProofState): void {
    if (next === state) return;
    state = next;
    listeners.forEach((listener) => listener());
  },
  subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
};

export const useProofState = (): DeviceProofState => useSyncExternalStore(proofState.subscribe, proofState.get);

/**
 * A new sign-in starts with nothing to say, and nothing is left to say of a session that was signed
 * out, except why: a lost key is said on the sign-in screen.
 */
export function clearProofStateWithSession(session: Pick<Session, 'subscribe' | 'getState'>): void {
  let before = session.getState().status;
  session.subscribe(() => {
    const { status } = session.getState();
    const signedIn = before === 'signed-out' && status !== 'signed-out';
    const signedOut = before !== 'signed-out' && status === 'signed-out';
    before = status;
    if (signedIn || (signedOut && proofState.get() !== 'lost')) proofState.set('ok');
  });
}
