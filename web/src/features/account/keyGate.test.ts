import { afterEach, describe, expect, it, vi } from 'vitest';
import { RolledBackKeysError, setKeyWatch } from '@/local/gate';
import { rolledBack } from '@/test/rolled-back';
import { gatedPasskeyDeps, gatedPrf } from './keyGate';

afterEach(() => setKeyWatch(undefined));

describe('a passkey’s wrap of the root key', () => {
  it('is neither made nor stored for keys the server went back to', async () => {
    rolledBack();
    const wrap = vi.fn(async () => ({ wrappedKey: new Uint8Array(), keyVersion: 1 }));
    const crypto = { prfWrapRoot: wrap, prfWrapRootV2: wrap, secretKeyV2Import: vi.fn(), release: vi.fn() };
    const passkeys = { creationOptions: vi.fn(async () => ({})), register: vi.fn() };
    const deps = gatedPasskeyDeps('account', passkeys, crypto);
    await expect(gatedPrf('account', crypto).prfWrapRoot()).rejects.toBeInstanceOf(RolledBackKeysError);
    await expect(deps.passkeys.register('Key', {}, undefined)).rejects.toBeInstanceOf(RolledBackKeysError);
    expect(wrap).not.toHaveBeenCalled();
    expect(passkeys.register).not.toHaveBeenCalled();
  });

  it('is gated under either version of the call, and nothing else is', async () => {
    rolledBack();
    const prfWrapRootV2 = vi.fn(async () => undefined);
    const release = vi.fn(async () => undefined);
    const gated = gatedPrf('account', { prfWrapRootV2, release });
    await expect(gated.prfWrapRootV2()).rejects.toBeInstanceOf(RolledBackKeysError);
    await gated.release();
    expect(prfWrapRootV2).not.toHaveBeenCalled();
    expect(release).toHaveBeenCalledOnce();
  });
});
