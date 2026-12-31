// @vitest-environment node
// Someone whose account signs with sig2 (a `v2` bundle, docs/crypto.md) to everyone who shares with
// them: a space member, the writer of an item and an emergency contact. The fake worker checks no
// real signature; the real one is checked against the vectors in src/crypto/vectors.test.ts.
import { describe, expect, it, vi } from 'vitest';
import type { EmergencyApi, GrantViewDto } from '@/api/emergency';
import { signedItem } from '@/api/signedWrites';
import type { ItemDto } from '@/api/types';
import { bundleIsGranteesOwn, confirmEmergencyContact } from '@/features/account/emergencyModel';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { createSpaceSigner } from '@/manifest/spaceSigner';
import { createWriteChecker } from '@/manifest/writes';
import { parseBundle, uuidBytes } from '@/sharing/bundle';
import { memoryPinStore } from '@/spaces/anchors';
import { makeBundleB64 } from '@/test/bundles';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { fakeSharingCrypto, fakeSpaceCrypto } from '@/test/fake-space-crypto';
import { INFRA, LEE, ME, SPACE, confirmedBy, fingerprintTextOf, memberView, spaceView } from './fixtures';
import { verifiedRecipient } from './verify';

const BUNDLE = makeBundleB64(LEE, 1, 0x11, 'sig2');

const unlock = async (account: string) => {
  resetFakeCrypto();
  await crypto.unlock(account, utf8(`wrapped:${account}`), new Uint8Array(), new Uint8Array());
};

async function roster() {
  const me = memberView(ME, 'sam@example.co', { role: 'owner' });
  const lee = await confirmedBy(ME, memberView(LEE, 'lee@example.co', { publicBundle: BUNDLE }));
  const traced = fakeSpaceCrypto();
  traced.ownFingerprintText = await fingerprintTextOf(me);
  return { me, lee, traced };
}

describe('a member with a sig2 account', () => {
  it('joins a space: a key may be sealed to them', async () => {
    const { me, lee, traced } = await roster();
    const recipient = await verifiedRecipient({ crypto: traced, spaceId: SPACE, members: [me, lee], me: ME }, lee);
    expect(recipient.id).toEqual(uuidBytes(LEE));
    expect(recipient.kx1).toEqual(parseBundle(decodeB64(BUNDLE))?.kx1);
  });

  it('writes an item of the space, which reads as signed', async () => {
    const { me, lee, traced } = await roster();
    const item: ItemDto = {
      id: '11111111-1111-4111-8111-111111111111',
      owner: `space:${SPACE}`,
      collectionId: INFRA,
      kind: 'login',
      format: 'kem1',
      revision: 2,
      keyVersion: 1,
      ciphertext: 'Y2lwaGVy',
      itemKey: 'a2V5',
      deleted: false,
    };
    await unlock(LEE);
    const signed = await signedItem(crypto, item);
    await unlock(ME);
    const view = spaceView({ grants: [{ collection: INFRA, grantee: `user:${LEE}`, permission: 'edit' }] });
    const spaceSigner = createSpaceSigner({
      spaces: { members: async () => [me, lee], get: async () => view },
      crypto,
      accountId: () => ME,
      chain: async () => ({ kind: 'unchained' }),
      trace: { crypto: traced, pins: memoryPinStore() },
    });
    const checker = createWriteChecker({ crypto, accountId: () => ME, spaceSigner });
    expect(await checker.verdict(signed)).toBe('signed');
    expect(await checker.verdict({ ...signed, revision: 9 })).toBe('invalid');
  });

  it('is an emergency contact: the root key may be sealed to them', async () => {
    const view: GrantViewDto = {
      grant: {
        id: 'g1',
        grantorId: ME,
        granteeEmail: 'lee@example.co',
        granteeId: LEE,
        kind: 'takeover',
        waitDays: 7,
        state: 'accepted',
        recoveryInitiatedAt: null,
        dueAt: null,
        createdAt: '2026-11-01T00:00:00Z',
        updatedAt: '2026-11-01T00:00:00Z',
      },
      grantorEmail: null,
      contactKeys: { publicBundle: BUNDLE, bundleSignature: encodeB64(utf8('sig')), keyVersion: 1 },
    };
    expect(bundleIsGranteesOwn(view)).toBe(true);

    const sharing = fakeSharingCrypto();
    const api: Pick<EmergencyApi, 'confirm'> = { confirm: vi.fn(async () => view.grant) };
    const fingerprint = { text: 'x', bytes: new Uint8Array(64), consistent: true };
    await confirmEmergencyContact({ api, crypto: sharing, keyVersion: async () => 1 }, view, fingerprint);
    const sealed = vi.mocked(api.confirm).mock.calls[0]?.[1] ?? '';
    expect(fromUtf8(decodeB64(sealed))).toBe(`root>emergency-access>${LEE}>${decodeB64(BUNDLE).length}`);
  });
});
