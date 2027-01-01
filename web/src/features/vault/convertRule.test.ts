import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { VaultItem } from './vault';

const state = vi.hoisted(() => ({ view: vi.fn(), policies: vi.fn() }));

vi.mock('@/app/services', () => ({ api: {} }));
vi.mock('@/api/spaces', async (original) => ({
  ...(await original<typeof import('@/api/spaces')>()),
  createSpacesApi: () => ({ get: state.view }),
}));
vi.mock('@/api/policies', async (original) => ({
  ...(await original<typeof import('@/api/policies')>()),
  createPoliciesApi: () => ({ forSpace: state.policies }),
}));

import { anyGrantHides, mayChangeType } from './convertRule';

const item = (kind: string, owner = 'space:s1'): VaultItem => ({
  id: 'i1',
  owner,
  kind,
  revision: 1,
  keyVersion: 1,
  collectionId: 'c1',
  data: kind === 'login' ? { password: 'made-up' } : {},
  sizes: { ciphertext: 1, itemKey: 1 },
});

const view = (permission: string) => ({
  collections: [{ id: 'c1' }, { id: 'c2' }],
  grants: [
    { collection: 'c1', grantee: 'user:a', permission: 'manage' },
    { collection: 'c1', grantee: 'group:g', permission },
  ],
});

beforeEach(() => {
  state.view.mockReset().mockResolvedValue(view('edit'));
  state.policies.mockReset().mockResolvedValue({ policies: { disableExport: false } });
});

describe('where a space keeps an item its type', () => {
  it('sees anyone’s grant that hides passwords, and takes an unknown collection as hidden', () => {
    const grants = view('view-hide-passwords') as never;
    expect(anyGrantHides(grants, 'c1')).toBe(true);
    expect(anyGrantHides(grants, 'c2')).toBe(false);
    expect(anyGrantHides(grants, 'c3')).toBe(true);
    expect(anyGrantHides(grants, undefined)).toBe(true);
  });

  it.each(['login', 'safe-code'])('keeps a %s whose collection hides passwords from someone', async (kind) => {
    state.view.mockResolvedValue(view('edit-hide-passwords'));
    expect(await mayChangeType(item(kind))).toBe(false);
  });

  it('keeps a safe code of a space that forbids exports', async () => {
    state.policies.mockResolvedValue({ policies: { disableExport: true } });
    expect(await mayChangeType(item('safe-code'))).toBe(false);
    expect(await mayChangeType(item('login'))).toBe(true);
  });

  it('refuses when the grants or the policies can’t be read', async () => {
    state.view.mockRejectedValue(new Error('offline'));
    await expect(mayChangeType(item('login'))).rejects.toThrow('offline');
    state.view.mockResolvedValue(view('edit'));
    state.policies.mockRejectedValue(new Error('offline'));
    await expect(mayChangeType(item('safe-code'))).rejects.toThrow('offline');
  });

  it('keeps any item with a hidden custom field whose collection hides passwords from someone', async () => {
    state.view.mockResolvedValue(view('view-hide-passwords'));
    const note = { ...item('note'), data: { fields: [{ name: 'Code', value: 'made-up', kind: 'hidden' }] } };
    expect(await mayChangeType(note)).toBe(false);
  });

  it('asks nothing about an item without a secret, or in the account’s own vault', async () => {
    expect(await mayChangeType(item('note'))).toBe(true);
    expect(await mayChangeType({ ...item('login'), data: { password: '' } })).toBe(true);
    expect(await mayChangeType(item('login', 'user:u1'))).toBe(true);
    expect(state.view).not.toHaveBeenCalled();
  });
});
