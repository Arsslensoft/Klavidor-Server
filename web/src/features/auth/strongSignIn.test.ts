// The combined sign-in, the identity check and the move of an account, against a stand-in server
// and the fake worker (docs/opaque2-pq-spec.md, section 4). The fake opens an answer whose first
// byte is not 0 and accepts an identity MAC whose first byte is the protocol that signed in.

import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { Prelogin } from '@/api/client';
import { ApiError, NetworkError } from '@/api/errors';
import type {
  AccountKeysResponse,
  SignInFinishRequest,
  SignInResponse,
  SignInStartRequest,
  SignInStartResponse,
  TokenResponse,
} from '@/api/types';
import { createSession } from '@/app/session';
import { UnreadableSignInError } from '@/crypto/opaque2';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import {
  CredentialsError,
  ServerChangedError,
  SignInEndedError,
  SignInKeysChangedError,
  describeError,
} from '@/lib/errors';
import { crypto, fakeCalls, fakeSecretKey, resetFakeCrypto } from '@/test/fake-crypto';
import { type SignInDeps, createSignIn } from './signIn';

const tokens: TokenResponse = {
  tokenType: 'DPoP',
  accessToken: 'access',
  expiresIn: 600,
  refreshToken: 'refresh',
  refreshExpiresIn: 86400,
  userId: 'user-1',
  deviceId: 'device-1',
  admin: false,
};

/** `length` bytes that start with `head`. */
function bytes(length: number, ...head: number[]): string {
  const out = new Uint8Array(length);
  out.set(head);
  return encodeB64(out);
}

const identityPublic = bytes(2624, 7);
const stronger = {
  kdf: { memoryKib: 65536, iterations: 3, parallelism: 4, salt: bytes(16) },
  signIn: 2,
  opaqueEpoch: 3,
  serverIdentityPublic: identityPublic,
  serverKeys: [3, 2].map((epoch) => ({ epoch, kx1Public: bytes(1600, epoch), signature: bytes(4691, 1) })),
};

interface Server {
  /** The records that answer: `1` for `opaque1`, else `opaque2` epochs. */
  records: number[];
  finish: Partial<SignInResponse>;
  identity: { publicKey?: string; mac?: (protocol: number) => string };
  /** The second byte of the trial's answer: 0 makes the trial fail. */
  trial: number;
}

function setup(over: Partial<Server> = {}, deviceId: string | null = null) {
  const server: Server = { records: [3], finish: {}, identity: {}, trial: 1, ...over };
  const session = createSession();
  const api = {
    prelogin: vi.fn(async (): Promise<Prelogin> => ({ ...stronger.kdf, stronger })),
    opaqueStart: vi.fn(async () => ({ response: encodeB64(utf8('server-response')), loginState: 'old-state' })),
    opaqueFinish: vi.fn(async (): Promise<SignInResponse> => ({ status: 'signed_in', tokens })),
    signInStart: vi.fn(
      async (body: SignInStartRequest): Promise<SignInStartResponse> => ({
        loginState: 'state',
        opaque1Response: bytes(320, server.records.includes(1) ? 1 : 0),
        answers: body.attempts.map(({ epoch }) => ({
          epoch,
          serverNonce: bytes(32, server.records.includes(epoch) ? 1 : 0, epoch),
          ctE: bytes(1600),
          ctC: bytes(1600),
          sealedOprfAndEnvelope: bytes(312),
          serverMac: bytes(64),
        })),
      }),
    ),
    signInFinish: vi.fn(
      async (body: SignInFinishRequest): Promise<SignInResponse> => ({
        status: 'signed_in',
        tokens,
        identity: {
          publicKey: server.identity.publicKey ?? identityPublic,
          mac: server.identity.mac?.(body.protocol) ?? bytes(64, body.protocol),
        },
        ...server.finish,
      }),
    ),
    dropSession: vi.fn(async () => undefined),
    twoFactor: vi.fn(async (): Promise<TokenResponse> => ({ ...tokens, moveGrant: 'grant-after-step' })),
    accountKeys: vi.fn(
      async (): Promise<AccountKeysResponse> => ({
        keyVersion: 1,
        kdf: stronger.kdf,
        wrappedRootKey: encodeB64(utf8('wrapped:user-1')),
        publicBundle: '',
        bundleSignature: '',
        sealedPrivateKeys: '',
      }),
    ),
    loginStart2: vi.fn(async () => ({ loginState: 'recheck', response: bytes(3608, 1) })),
    accountMoveStart: vi.fn(async () => ({ epoch: 3, response: bytes(60), ticket: 'ticket' })),
    accountMoveProve: vi.fn(async () => ({ pending: 'pending', loginResponse: bytes(3608, server.trial) })),
    accountMoveCommit: vi.fn(async () => undefined),
  };
  const secretKeys = createSecretKeyStore(memoryBackend());
  const deps: SignInDeps = {
    api,
    secretKeys,
    securityKey: {
      options: vi.fn(async () => ({})),
      verify: vi.fn(async () => tokens),
    },
    crypto,
    session,
    device: () => ({ id: deviceId, name: 'Web', kind: 'kemlock-web' }),
    now: () => 1_000,
  };
  return { api, session, secretKeys, server, signIn: createSignIn(deps) };
}

const signIn = (made: ReturnType<typeof setup>) => made.signIn.password('sam@example.co', 'correct horse battery');
const finishBody = (made: ReturnType<typeof setup>) => made.api.signInFinish.mock.calls[0]![0];
const settled = () => new Promise((resolve) => setTimeout(resolve, 20));

beforeEach(() => resetFakeCrypto());

describe('the combined sign-in', () => {
  it('sends one attempt per offered epoch with the opaque1 request, and finishes with the newest', async () => {
    const made = setup({ records: [3, 2, 1] });
    await expect(signIn(made)).resolves.toEqual({ status: 'signed-in', admin: false });
    const start = made.api.signInStart.mock.calls[0]![0];
    expect(start.email).toBe('sam@example.co');
    expect(start.opaque1Request).toBeTruthy();
    expect(start.attempts.map((attempt) => attempt.epoch)).toEqual([3, 2]);
    expect(finishBody(made)).toMatchObject({ protocol: 2, epoch: 3, loginState: 'state' });
    expect(fromUtf8(decodeB64(finishBody(made).deviceMac))).toBe('device-mac:session:2');
    expect(fakeCalls.filter((call) => call === 'verifyOpaque2ServerKey')).toHaveLength(2);
    expect(made.api.opaqueStart).not.toHaveBeenCalled();
    expect(made.api.accountMoveStart).not.toHaveBeenCalled();
  });

  it('tries an older epoch, then opaque1, which names no epoch', async () => {
    const older = setup({ records: [2] });
    await signIn(older);
    expect(finishBody(older)).toMatchObject({ protocol: 2, epoch: 2 });

    const first = setup({ records: [1] });
    await signIn(first);
    expect(finishBody(first)).toMatchObject({ protocol: 1 });
    expect(finishBody(first)).not.toHaveProperty('epoch');
  });

  it('is a wrong password when nothing finishes, and sends no finish', async () => {
    const made = setup({ records: [] });
    await expect(signIn(made)).rejects.toBeInstanceOf(CredentialsError);
    expect(made.api.signInFinish).not.toHaveBeenCalled();
  });

  it.each<[string, Server['identity']]>([
    ['another identity key', { publicKey: bytes(2624, 8) }],
    ['a MAC that is not this sign-in’s', { mac: () => bytes(64, 9) }],
  ])('refuses %s: no token is kept and the session is signed out', async (_name, identity) => {
    const made = setup({ identity });
    // With a key typed, which a sign-in that went through would keep in this browser.
    await expect(
      made.signIn.password('sam@example.co', 'correct horse battery', fakeSecretKey()),
    ).rejects.toBeInstanceOf(ServerChangedError);
    expect(made.session.tokenStore.get()).toBeUndefined();
    expect(made.api.dropSession).toHaveBeenCalledWith(tokens);
    expect(made.api.accountKeys).not.toHaveBeenCalled();
    expect((await made.secretKeys.find('sam@example.co')).used).toBeFalsy();
  });

  it('keeps a typed Secret Key once the server has proved itself', async () => {
    const made = setup();
    await made.signIn.password('sam@example.co', 'correct horse battery', fakeSecretKey());
    expect((await made.secretKeys.find('sam@example.co')).used).toBe(true);
  });

  it('refuses a finish with no identity at all', async () => {
    const made = setup({ finish: { identity: null } });
    await expect(signIn(made)).rejects.toBeInstanceOf(ServerChangedError);
    expect(made.session.tokenStore.get()).toBeUndefined();
  });

  it('only drops the tokens of a device the server already knows', async () => {
    const made = setup({ identity: { publicKey: bytes(2624, 8) } }, 'device-1');
    await expect(signIn(made)).rejects.toBeInstanceOf(ServerChangedError);
    expect(made.api.dropSession).not.toHaveBeenCalled();
  });

  it('refuses answers that are not those of the attempts, and finishes nothing', async () => {
    const made = setup();
    made.api.signInStart.mockResolvedValueOnce({ loginState: 's', opaque1Response: bytes(320), answers: [] });
    await expect(signIn(made)).rejects.toBeInstanceOf(UnreadableSignInError);
    expect(made.api.signInFinish).not.toHaveBeenCalled();
  });

  it('starts over once when the server’s keys changed, then says to try later', async () => {
    const changed = () => new ApiError(409, { type: 'urn:kemlock:problem:sign-in-keys-changed' } as never);
    const once = setup();
    once.api.signInStart.mockRejectedValueOnce(changed());
    await expect(signIn(once)).resolves.toMatchObject({ status: 'signed-in' });
    expect(once.api.prelogin).toHaveBeenCalledTimes(2);

    const twice = setup();
    twice.api.signInStart.mockRejectedValue(changed());
    await expect(signIn(twice)).rejects.toBeInstanceOf(SignInKeysChangedError);
    expect(twice.api.signInStart).toHaveBeenCalledTimes(2);
  });

  it('signs in the old way with a server that says it offers this and does not', async () => {
    const made = setup();
    made.api.signInStart.mockRejectedValue(new ApiError(404, undefined));
    await expect(signIn(made)).resolves.toMatchObject({ status: 'signed-in' });
    expect(made.api.signInStart).toHaveBeenCalledTimes(2);
    expect(made.api.opaqueFinish).toHaveBeenCalledTimes(1);
  });

  it('starts over once when the answer to a finish was lost', async () => {
    const made = setup();
    made.api.signInFinish.mockRejectedValueOnce(new NetworkError(new Error('cut')));
    await expect(signIn(made)).resolves.toMatchObject({ status: 'signed-in' });
    expect(made.api.signInStart).toHaveBeenCalledTimes(2);
  });

  it('starts over once when the account changed before the finish, then says the password is wrong', async () => {
    const refused = () => new ApiError(401, { type: 'urn:kemlock:problem:unauthorized' } as never);
    const once = setup();
    once.api.signInFinish.mockRejectedValueOnce(refused());
    await expect(signIn(once)).resolves.toMatchObject({ status: 'signed-in' });
    expect(once.api.prelogin).toHaveBeenCalledTimes(2);

    const twice = setup();
    twice.api.signInFinish.mockRejectedValue(refused());
    await expect(signIn(twice)).rejects.toMatchObject({ status: 401 });
    expect(twice.api.signInFinish).toHaveBeenCalledTimes(2);
  });

  it('signs in a new account the same way, with the key it has', async () => {
    const made = setup();
    await made.signIn.start('sam@example.co', utf8('master'), utf8('wrapped:user-1'), utf8('sealed'));
    expect(made.api.signInFinish).toHaveBeenCalledTimes(1);
    expect(made.api.opaqueStart).not.toHaveBeenCalled();
  });
});

describe('an account another device moved in between', () => {
  const movedKeys = (made: ReturnType<typeof setup>) =>
    made.api.accountKeys.mockResolvedValueOnce({
      keyVersion: 1,
      kdf: stronger.kdf,
      wrappedRootKey: encodeB64(utf8('wrapped:user-1')),
      publicBundle: '',
      bundleSignature: '',
      sealedPrivateKeys: '',
      authProtocolVersion: 2,
      opaqueEpoch: 3,
    });

  it('opens the wrap with a re-check’s export key and sends no finalization', async () => {
    const made = setup({ records: [1] });
    movedKeys(made);
    await expect(signIn(made)).resolves.toMatchObject({ status: 'signed-in' });
    expect(made.api.loginStart2).toHaveBeenCalledTimes(1);
    expect(made.api.signInFinish).toHaveBeenCalledTimes(1);
  });

  it('says to sign in again when the re-check does not open', async () => {
    const made = setup({ records: [1] });
    movedKeys(made);
    made.api.loginStart2.mockResolvedValueOnce({ loginState: 'r', response: bytes(3608) });
    // The sign-in is dropped by then, so the words don't ask to sign out of it first.
    const failed = await signIn(made).catch((error: unknown) => error);
    expect(failed).toBeInstanceOf(SignInEndedError);
    expect(describeError(failed)).toEqual({ id: 'error.signInEnded' });
  });
});

describe('moving the account', () => {
  const granted = { finish: { moveGrant: 'grant' }, records: [1] };

  it('runs after the sign-in: start, prove, trial, commit', async () => {
    const made = setup(granted);
    await signIn(made);
    await vi.waitFor(() => expect(made.api.accountMoveCommit).toHaveBeenCalledTimes(1));
    expect(made.api.accountMoveStart).toHaveBeenCalledWith({
      grant: 'grant',
      request: encodeB64(utf8('move-reg:3')),
    });
    expect(made.api.accountMoveProve).toHaveBeenCalledWith(
      expect.objectContaining({ ticket: 'ticket', keyVersion: 1 }),
    );
    expect(made.api.accountMoveCommit).toHaveBeenCalledWith({
      pending: 'pending',
      finalization: encodeB64(utf8('move-fin')),
    });
  });

  it('takes the grant of the second step', async () => {
    const made = setup({ finish: { status: 'two_factor_required', tokens: null, challenge: 'c' }, records: [1] });
    await expect(signIn(made)).resolves.toMatchObject({ status: 'second-step' });
    expect(fakeCalls).not.toContain('accountMoveBegin');
    await made.signIn.secondStep('123456');
    await vi.waitFor(() => expect(made.api.accountMoveCommit).toHaveBeenCalledTimes(1));
    expect(made.api.accountMoveStart).toHaveBeenCalledWith(expect.objectContaining({ grant: 'grant-after-step' }));
  });

  it('sends a commit that got no answer once more', async () => {
    const made = setup(granted);
    made.api.accountMoveCommit.mockRejectedValue(new NetworkError(new Error('cut')));
    await signIn(made);
    await vi.waitFor(() => expect(made.api.accountMoveCommit).toHaveBeenCalledTimes(2));
    await settled();
    expect(made.api.accountMoveCommit).toHaveBeenCalledTimes(2);
  });

  it('never commits when the trial fails, and the sign-in stands', async () => {
    const made = setup({ ...granted, trial: 0 });
    await expect(signIn(made)).resolves.toMatchObject({ status: 'signed-in' });
    await vi.waitFor(() => expect(fakeCalls).toContain('accountMoveTrial'));
    await settled();
    expect(made.api.accountMoveCommit).not.toHaveBeenCalled();
    expect(made.session.getState().status).toBe('unlocked');
  });

  it('stops when the server answers for another epoch', async () => {
    const made = setup(granted);
    made.api.accountMoveStart.mockResolvedValueOnce({ epoch: 4, response: bytes(60), ticket: 't' });
    await signIn(made);
    await vi.waitFor(() => expect(made.api.accountMoveStart).toHaveBeenCalled());
    await settled();
    expect(made.api.accountMoveProve).not.toHaveBeenCalled();
  });
});
