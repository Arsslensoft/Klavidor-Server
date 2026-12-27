import { describe, expect, it, vi } from 'vitest';
import { decodeB64, encodeB64, utf8 } from '@/lib/b64url';
import { KeysMismatchError } from '@/lib/errors';
import { openWithRoot } from './openWithRoot';

const KEYS = { keyVersion: 3, sealedPrivateKeys: encodeB64(utf8('sealed')), publicBundle: encodeB64(utf8('bundle')) };

describe('opening the vault with a root key', () => {
  it('unlocks at the one version of the wrap and the keys, with the bundle to hold them to', async () => {
    const unlockWithRoot = vi.fn(async () => undefined);
    await openWithRoot({ unlockWithRoot }, 'account', utf8('root'), 3, KEYS);
    // Decoded as the code decodes them: under jsdom `utf8` makes arrays of another realm, never equal.
    expect(unlockWithRoot).toHaveBeenCalledWith('account', utf8('root'), {
      keyVersion: 3,
      sealedPrivateKeys: decodeB64(KEYS.sealedPrivateKeys),
      publicBundle: decodeB64(KEYS.publicBundle),
    });
  });

  it.each([
    ['an older wrap', 2, KEYS],
    ['a newer wrap', 4, KEYS],
    ['no bundle', 3, { ...KEYS, publicBundle: '' }],
    ['no private keys', 3, { ...KEYS, sealedPrivateKeys: '' }],
  ])('refuses %s', async (_what, wrapVersion, keys) => {
    const unlockWithRoot = vi.fn(async () => undefined);
    await expect(openWithRoot({ unlockWithRoot }, 'account', utf8('root'), wrapVersion, keys)).rejects.toBeInstanceOf(
      KeysMismatchError,
    );
    expect(unlockWithRoot).not.toHaveBeenCalled();
  });
});
