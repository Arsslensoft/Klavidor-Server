import { describe, expect, it, vi } from 'vitest';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { encodeB64, utf8 } from '@/lib/b64url';
import { crypto as fakeCrypto, fakeCalls, fakeSecretKey, resetFakeCrypto } from '@/test/fake-crypto';
import { wireProof } from './proofWire';
import type { ReauthDeps } from './reauth';
import { WrongPasswordError } from './profileModel';

function deps() {
  const prelogin = vi.fn(async () => ({
    salt: encodeB64(new Uint8Array(16)),
    memoryKib: 1,
    iterations: 1,
    parallelism: 1,
  }));
  const opaqueStart = vi.fn(async () => ({ response: encodeB64(new Uint8Array(4)), loginState: 'state' }));
  const crypto = {
    masterKey: vi.fn(async () => new Uint8Array(4)),
    opaqueLoginStart: vi.fn(async () => ({ request: new Uint8Array(4), state: new Uint8Array(4) })),
    opaqueLoginFinish: vi.fn(async () => ({
      finalization: new Uint8Array([1, 2, 3]),
      exportKey: new Uint8Array(4),
    })),
    release: vi.fn(async () => undefined),
  };
  const wiring = { api: { prelogin, opaqueStart }, crypto } as unknown as ReauthDeps;
  return { wiring, prelogin, opaqueStart, crypto };
}

describe('the proof as it goes to the server', () => {
  it('sends a typed code trimmed and a key answer as it is, with no login', async () => {
    const { wiring, prelogin } = deps();
    expect(await wireProof(wiring, 'sam@example.org', ' 123456 ')).toBe('123456');
    const answer = { webauthn: { id: 'c' } };
    expect(await wireProof(wiring, 'sam@example.org', answer)).toBe(answer);
    expect(prelogin).not.toHaveBeenCalled();
  });

  it('turns the master password into the last two messages of a fresh OPAQUE login for the address', async () => {
    const { wiring, prelogin, opaqueStart } = deps();
    const proof = await wireProof(wiring, 'sam@example.org', { masterPassword: 'hunter2' });
    expect(proof).toEqual({
      password: { loginState: 'state', finalization: encodeB64(new Uint8Array([1, 2, 3])) },
    });
    expect(prelogin).toHaveBeenCalledWith('sam@example.org');
    expect(opaqueStart).toHaveBeenCalledOnce();
  });

  it('makes a new login for every request, as a login state works once', async () => {
    const { wiring, opaqueStart } = deps();
    await wireProof(wiring, 'sam@example.org', { masterPassword: 'hunter2' });
    await wireProof(wiring, 'sam@example.org', { masterPassword: 'hunter2' });
    expect(opaqueStart).toHaveBeenCalledTimes(2);
  });

  it('fails as a wrong password where the client sees it, before anything is sent', async () => {
    const { wiring, crypto } = deps();
    crypto.opaqueLoginFinish.mockRejectedValue(new Error('bad'));
    await expect(wireProof(wiring, 'sam@example.org', { masterPassword: 'nope' })).rejects.toBeInstanceOf(
      WrongPasswordError,
    );
  });

  it('forwards a typed Secret Key with the password', async () => {
    resetFakeCrypto();
    const kdf = { salt: encodeB64(new Uint8Array(16)), memoryKib: 1, iterations: 1, parallelism: 1 };
    const wiring: ReauthDeps = {
      api: {
        prelogin: vi.fn(async () => kdf),
        opaqueStart: vi.fn(async () => ({ response: encodeB64(utf8('resp')), loginState: 'state-v2' })),
      },
      crypto: fakeCrypto,
      secretKeys: createSecretKeyStore(memoryBackend()),
    };
    const proof = await wireProof(wiring, 'sam@example.org', {
      masterPassword: 'correct horse battery',
      secretKey: fakeSecretKey(),
    });
    expect(proof).toMatchObject({ password: { loginState: 'state-v2' } });
    expect(fakeCalls).toContain('derive2skdAuthSecretV3');
  });
});
