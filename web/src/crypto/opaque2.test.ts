// The shape checks and the byte layouts of the combined sign-in (docs/opaque2-pq-spec.md, 4.3 and
// 4.4). Signatures and keys are checked in the worker; here only what the page puts together.

import { describe, expect, it, vi } from 'vitest';

import type { PreloginResponse, SignInAnswer } from '@/api/types';
import { encodeB64 } from '@/lib/b64url';
import { UnreadableSignInError, attemptOf, checkServerKeys, responseBytes } from './opaque2';

const bytes = (length: number, fill: number) => new Uint8Array(length).fill(fill);
const b64 = (length: number, fill = 1) => encodeB64(bytes(length, fill));
const serverKey = (epoch: number) => ({ epoch, kx1Public: b64(1600), signature: b64(4691) });

function prelogin(over: Partial<PreloginResponse> = {}): PreloginResponse {
  return {
    kdf: { memoryKib: 65536, iterations: 3, parallelism: 4, salt: b64(16) },
    signIn: 2,
    opaqueEpoch: 3,
    serverIdentityPublic: b64(2624),
    serverKeys: [serverKey(3), serverKey(2)],
    ...over,
  };
}

const worker = () => ({ verifyOpaque2ServerKey: vi.fn(async () => undefined) });

describe('the server keys of a prelogin', () => {
  it('are checked one by one under the advertised identity', async () => {
    const crypto = worker();
    const checked = await checkServerKeys(crypto, prelogin());
    expect(checked.keys.map((key) => key.epoch)).toEqual([3, 2]);
    expect(checked.identityPublic).toBe(b64(2624));
    expect(crypto.verifyOpaque2ServerKey).toHaveBeenCalledTimes(2);
    expect(crypto.verifyOpaque2ServerKey).toHaveBeenCalledWith(serverKey(2), b64(2624));
  });

  it.each<[string, Partial<PreloginResponse>]>([
    ['no keys', { serverKeys: [] }],
    ['nine keys', { opaqueEpoch: 9, serverKeys: [9, 8, 7, 6, 5, 4, 3, 2, 1].map(serverKey) }],
    ['epochs that rise', { opaqueEpoch: 2, serverKeys: [serverKey(2), serverKey(3)] }],
    ['an epoch listed twice', { serverKeys: [serverKey(3), serverKey(3)] }],
    ['epoch zero', { opaqueEpoch: 0, serverKeys: [serverKey(0)] }],
    ['an epoch too large', { opaqueEpoch: 2 ** 32, serverKeys: [serverKey(2 ** 32)] }],
    ['a short key', { serverKeys: [{ ...serverKey(3), kx1Public: b64(1599) }] }],
    ['a short signature', { serverKeys: [{ ...serverKey(3), signature: b64(4690) }] }],
    ['padding', { serverKeys: [{ ...serverKey(3), kx1Public: `${b64(1600)}=` }] }],
    ['no identity', { serverIdentityPublic: undefined }],
    ['a short identity', { serverIdentityPublic: b64(32) }],
    ['another epoch beside them', { opaqueEpoch: 2 }],
  ])('are unreadable with %s, and nothing is verified', async (_name, over) => {
    const crypto = worker();
    await expect(checkServerKeys(crypto, prelogin(over))).rejects.toBeInstanceOf(UnreadableSignInError);
    expect(crypto.verifyOpaque2ServerKey).not.toHaveBeenCalled();
  });

  it('are unreadable when a signature does not verify', async () => {
    const crypto = worker();
    crypto.verifyOpaque2ServerKey.mockRejectedValueOnce(new Error('invalid'));
    await expect(checkServerKeys(crypto, prelogin())).rejects.toBeInstanceOf(UnreadableSignInError);
  });
});

describe('the sign-in wire layouts', () => {
  it('splits a login request into the members of an attempt', () => {
    const request = new Uint8Array(3296);
    new DataView(request.buffer).setUint32(0, 7);
    request.fill(2, 4, 36);
    request.fill(3, 36, 1636);
    request.fill(4, 1636, 3236);
    request.fill(5, 3236);
    expect(attemptOf(request)).toEqual({
      epoch: 7,
      clientNonce: b64(32, 2),
      ctS: b64(1600, 3),
      ephCPk: b64(1600, 4),
      sealedOprfReq: b64(60, 5),
    });
    expect(() => attemptOf(request.subarray(1))).toThrow(UnreadableSignInError);
  });

  it('joins an answer into a login response', () => {
    const answer: SignInAnswer = {
      epoch: 7,
      serverNonce: b64(32, 1),
      ctE: b64(1600, 2),
      ctC: b64(1600, 3),
      sealedOprfAndEnvelope: b64(312, 4),
      serverMac: b64(64, 5),
    };
    const response = responseBytes(answer);
    expect(response).toHaveLength(3608);
    expect([response[0], response[32], response[1632], response[3232], response[3544]]).toEqual([1, 2, 3, 4, 5]);
    expect(() => responseBytes({ ...answer, ctC: b64(1599) })).toThrow(UnreadableSignInError);
  });
});
