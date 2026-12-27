// The first master password of an account that has none (POST /kem/v1/account/password/first).
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { loadEstimator } from '@/features/reports/strength';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { fakeSecretKey } from '@/test/fake-crypto';
import { renderWithIntl } from '@/test/render';
import { FirstPasswordCard, type FirstPasswordCardProps } from './FirstPasswordCard';
import { SecretKeyReplaceError } from '@/lib/errors';
import { type FirstPasswordDeps, setFirstPassword } from './profileModel';
import { describeFirstPasswordError } from './useFirstPassword';

vi.mock('@/app/services', () => ({ api: {}, session: {} }));
// Under Vitest `@/crypto-port` is the fake worker's module, which also has `fakeSecretKey`.
vi.mock('@/crypto-port', async (original) => ({ ...(await original<object>()), vaultCrypto: {} }));

const PROOF = { webauthn: { id: 'key-1' } } as never;

beforeAll(async () => {
  await loadEstimator();
});

function card(over: Partial<FirstPasswordCardProps> = {}) {
  const props: FirstPasswordCardProps = {
    done: false,
    hasKey: true,
    email: 'ada@example.org',
    keyProof: vi.fn(async () => PROOF),
    busy: false,
    secretKey: vi.fn(async () => ({ key: fakeSecretKey(), made: false })),
    set: vi.fn(async () => true),
    ...over,
  };
  renderWithIntl(<FirstPasswordCard {...props} />);
  return props;
}

describe('the first master password', () => {
  it('is registered on its own routes and sent with the key answer', async () => {
    const api = {
      firstPasswordStart: vi.fn(async () => ({ response: encodeB64(utf8('reg-response')), ticket: 'ticket-1' })),
      firstPassword: vi.fn(async () => undefined),
      credentialsStart: vi.fn(),
      accountKeys: vi.fn(async () => ({ keyVersion: 1 })),
    };
    const crypto = {
      masterKey: vi.fn(async (password: string) => utf8(`mk:${password}`)),
      secretKeyV2Import: vi.fn(async (text: string) => utf8(`sk:${text}`)),
      derive2skdAuthSecretV3: vi.fn(async () => utf8('auth')),
      sealSecretKey: vi.fn(async () => ({ sealed: utf8('sealed-copy'), keyVersion: 1 })),
      opaqueRegisterStart: vi.fn(async () => ({ request: utf8('reg-request'), state: 'reg-state' })),
      opaqueRegisterFinish: vi.fn(async () => ({ upload: utf8('upload'), exportKey: utf8('export') })),
      rewrapRootV3: vi.fn(async () => utf8('wrap')),
      release: vi.fn(async () => undefined),
    };
    const secretKeys = createSecretKeyStore(memoryBackend());
    const deps = {
      api,
      crypto,
      secretKeys,
      features: async () => ['secret-key'],
      randomBytes: () => new Uint8Array(16),
    } as unknown as FirstPasswordDeps;

    await setFirstPassword(deps, {
      email: 'ada@example.org',
      password: 'tarmac lantern pickle orbit',
      secretKey: fakeSecretKey(),
      proof: PROOF,
    });

    expect(api.firstPasswordStart).toHaveBeenCalled();
    expect(api.credentialsStart).not.toHaveBeenCalled();
    const [[sent]] = api.firstPassword.mock.calls as unknown as [[Record<string, unknown>]];
    expect(Object.keys(sent).sort()).toEqual([
      'kdf',
      'proof',
      'sealedSecretKey',
      'secretKeyVersion',
      'ticket',
      'upload',
      'wrappedRootKey',
    ]);
    expect(sent['secretKeyVersion']).toBe(2);
    expect((await secretKeys.find('ada@example.org')).current).toBe(fakeSecretKey());
    expect(sent['ticket']).toBe('ticket-1');
    expect(sent['proof']).toBe(PROOF);
    expect(fromUtf8(decodeB64(sent['wrappedRootKey'] as string))).toBe('wrap');
  });

  it('is not set with another Secret Key than the account keeps', async () => {
    const api = {
      firstPasswordStart: vi.fn(),
      firstPassword: vi.fn(),
      accountKeys: vi.fn(async () => ({ keyVersion: 1, sealedSecretKey: 'c2s' })),
    };
    const crypto = { openSecretKey: vi.fn(async () => ({ formatted: fakeSecretKey(2) })) };
    const secretKeys = createSecretKeyStore(memoryBackend());
    const deps = { api, crypto, secretKeys } as unknown as FirstPasswordDeps;

    await expect(
      setFirstPassword(deps, {
        email: 'ada@example.org',
        password: 'tarmac lantern pickle orbit',
        secretKey: fakeSecretKey(),
        proof: PROOF,
      }),
    ).rejects.toBeInstanceOf(SecretKeyReplaceError);
    expect(api.firstPasswordStart).not.toHaveBeenCalled();
    expect(api.firstPassword).not.toHaveBeenCalled();
  });

  it('is sent only once typed twice, with an answer of the key', async () => {
    const props = card();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set a master password' }));
    await user.type(screen.getByLabelText('New master password'), 'tarmac lantern pickle orbit');
    await user.type(screen.getByLabelText('Type it again'), 'tarmac lantern pickle orbiX');
    const confirm = screen.getByRole('button', { name: 'Set the password' });
    expect(confirm).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    await user.click(confirm);
    expect(props.set).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toHaveTextContent("The two passwords don't match.");
    await user.clear(screen.getByLabelText('Type it again'));
    await user.type(screen.getByLabelText('Type it again'), 'tarmac lantern pickle orbit');
    await user.click(confirm);
    expect(props.set).toHaveBeenCalledWith('tarmac lantern pickle orbit', PROOF, fakeSecretKey());
  });

  it('has a new Secret Key saved before a password is typed', async () => {
    const props = card({ secretKey: vi.fn(async () => ({ key: fakeSecretKey(), made: true })) });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set a master password' }));
    expect(screen.queryByLabelText('New master password')).not.toBeInTheDocument();
    expect(screen.getByTestId('secret-key')).toHaveTextContent(fakeSecretKey());
    await user.type(screen.getByLabelText(/type the last 5 characters/), fakeSecretKey().slice(-5));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.type(screen.getByLabelText('New master password'), 'tarmac lantern pickle orbit');
    expect(props.set).not.toHaveBeenCalled();
  });

  it('asks for a key to be added first when the account has none', () => {
    card({ hasKey: false });
    expect(screen.getByText(/Add a passkey or security key first/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Set a master password' })).not.toBeInTheDocument();
  });

  it('says so where the server does not give this account one', () => {
    const refused = new ApiError(403, { type: 'urn:kemlock:problem:no-password', title: 'x', status: 403 } as never);
    expect(describeFirstPasswordError(refused)).toEqual({ id: 'security.firstPassword.refused' });
  });
});
