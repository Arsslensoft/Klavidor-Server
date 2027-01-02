import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { EmergencyItemDto, GrantViewDto } from '@/api/emergency';
import type { EmergencyKeyHandle, OpenItemInput } from '@/crypto/types';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { fingerprintBytes, fingerprintText, uuidBytes } from '@/sharing/bundle';
import { renderWithIntl } from '@/test/render';
import { EmergencyVault } from './EmergencyVault';
import { type EmergencyVaultCrypto, readGrantorVault } from './emergencyVault';
import { GrantorFingerprint } from './GrantorFingerprint';
import { comparedFingerprint, rememberFingerprint } from './grantorKey';

const GRANTOR = '70000000-0000-4000-8000-000000000001';
const HANDLE = 7 as EmergencyKeyHandle;
const GRANT = {
  grantId: 'g1',
  grantorId: GRANTOR,
  sealedKey: 'c2VhbGVk',
  grantorKeys: { publicBundle: 'YnVu', bundleSignature: 'c2ln', keyVersion: 2 },
};

function dto(id: string, kind: string, body: string): EmergencyItemDto {
  return { id, kind, revision: 3, keyVersion: 1, ciphertext: body, itemKey: 'aw', updatedAt: '2026-11-01T00:00:00Z' };
}

/** A worker whose "ciphertext" is the body itself; it records the calls. */
function fakeWorker() {
  const opened: OpenItemInput[] = [];
  const released: number[] = [];
  const crypto: EmergencyVaultCrypto = {
    openEmergencyKey: vi.fn(async () => HANDLE),
    openEmergencyItem: vi.fn(async (_handle: EmergencyKeyHandle, input: OpenItemInput) => {
      opened.push(input);
      if (input.ciphertext === 'broken') throw new Error('invalid');
      return input.ciphertext;
    }),
    release: vi.fn(async (handle: number) => {
      released.push(handle);
    }) as EmergencyVaultCrypto['release'],
    // A signature verifies when it says so under the bundle it was made for.
    itemWriteVerify: vi.fn(async (_bundle: string, _fields: unknown, signature: string) => signature === 'good'),
    verifyBundle: vi.fn(async () => true),
    fingerprint: vi.fn(async (bundle: string) => fingerprintText(await fingerprintBytes(decodeB64(bundle)))),
  };
  return { crypto, opened, released };
}

const login = dto('i1', 'login', JSON.stringify({ name: 'Bank', username: 'sam', password: 'hunter2' }));
const settings = dto('i2', 'settings', JSON.stringify({ name: 'mine' }));
const bad = dto('i3', 'note', 'broken');
const note = dto('i4', 'note', JSON.stringify({ title: 'Letter', text: 'read me' }));

describe('the grantor’s vault', () => {
  it('reads every page under the grantor’s own owner and then drops the key', async () => {
    const worker = fakeWorker();
    const items = vi.fn(async (_id: string, cursor?: string) =>
      cursor === undefined ? { items: [login, settings, bad], next: 'p2' } : { items: [note], next: null },
    );
    const read = await readGrantorVault({ api: { items }, crypto: worker.crypto }, GRANT, () => false);
    expect(read?.items.map((item) => item.id)).toEqual(['i1', 'i4']);
    expect(read?.unreadable).toBe(1);
    expect(items).toHaveBeenNthCalledWith(2, 'g1', 'p2');
    // The account's own settings are never opened.
    expect(worker.opened.map((input) => input.id)).toEqual(['i1', 'i3', 'i4']);
    expect(worker.opened[0]).toMatchObject({ owner: `user:${GRANTOR}`, kind: 'login', revision: 3 });
    expect(worker.released).toEqual([HANDLE]);
  });

  it('stops and drops the key when the view is closed', async () => {
    const worker = fakeWorker();
    let closed = false;
    const items = vi.fn(async () => {
      closed = true;
      return { items: [login], next: null };
    });
    expect(await readGrantorVault({ api: { items }, crypto: worker.crypto }, GRANT, () => closed)).toBeNull();
    expect(worker.opened).toEqual([]);
    expect(worker.released).toEqual([HANDLE]);
  });

  it('gives up on a list that repeats itself', async () => {
    const worker = fakeWorker();
    const items = vi.fn(async () => ({ items: [], next: 'again' }));
    await expect(readGrantorVault({ api: { items }, crypto: worker.crypto }, GRANT, () => false)).rejects.toThrow();
    expect(worker.released).toEqual([HANDLE]);
  });

  it('marks what is in the Trash, lists it last and shows an item’s tags', async () => {
    const worker = fakeWorker();
    const gone = dto('i5', 'login', JSON.stringify({ name: 'Alpha', username: 'old', trashedAt: 1 }));
    const kept = dto('i6', 'login', JSON.stringify({ name: 'Zeta', username: 'sam', tags: ['work', 'bank'] }));
    const api = { items: vi.fn(async () => ({ items: [gone, kept], next: null })), file: vi.fn() };
    renderWithIntl(<EmergencyVault grant={GRANT} api={api} crypto={worker.crypto} onClose={vi.fn()} />);
    const user = userEvent.setup();
    const buttons = await screen.findAllByRole('button', { name: /^Open / });
    expect(buttons.map((button) => button.getAttribute('aria-label'))).toEqual(['Open Zeta', 'Open Alpha']);
    expect(screen.getByText('In the Trash')).toBeInTheDocument();
    await user.click(buttons[0]!);
    expect(screen.getByText('work, bank')).toBeInTheDocument();
    expect(screen.queryByText('They had moved this item to the Trash.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'All items' }));
    await user.click(screen.getByRole('button', { name: 'Open Alpha' }));
    expect(screen.getByText('They had moved this item to the Trash.')).toBeInTheDocument();
  });

  it('says the server’s word is all there is for what it shows', async () => {
    const worker = fakeWorker();
    const api = { items: vi.fn(async () => ({ items: [login], next: null })), file: vi.fn() };
    renderWithIntl(<EmergencyVault grant={GRANT} api={api} crypto={worker.crypto} onClose={vi.fn()} />);
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Open Bank' }));
    expect(screen.getByText(/can't check that the server hands over what they really kept/)).toBeInTheDocument();
  });

  it('shows an item read-only and keeps its password hidden', async () => {
    const worker = fakeWorker();
    const api = { items: vi.fn(async () => ({ items: [login], next: null })), file: vi.fn() };
    const onClose = vi.fn();
    renderWithIntl(<EmergencyVault grant={GRANT} api={api} crypto={worker.crypto} onClose={onClose} />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Open Bank' }));
    expect(screen.getByText('sam')).toBeInTheDocument();
    expect(screen.queryByText('hunter2')).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /edit/i })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalled();
    await waitFor(() => expect(worker.released).toContain(HANDLE));
  });
});

/** The grantor's public bundle at key version 2, with `fill` as its keys. */
function bundleOf(fill: number): string {
  const label = new TextEncoder().encode('kemlock/v1/bundle');
  // The label, the account, the key version, the kx1 key and the sig1 key.
  const bytes = new Uint8Array(label.length + 16 + 4 + 1600 + 1984).fill(fill);
  bytes.set(label, 0);
  bytes.set(uuidBytes(GRANTOR), label.length);
  new DataView(bytes.buffer).setUint32(label.length + 16, 2);
  return encodeB64(bytes);
}

const keys = (fill: number) => ({ publicBundle: bundleOf(fill), bundleSignature: 'c2ln', keyVersion: 2 });

const signed = (id: string, name: string, over: Partial<EmergencyItemDto> = {}): EmergencyItemDto => ({
  ...dto(id, 'login', JSON.stringify({ name, username: 'sam' })),
  writer: GRANTOR,
  writerKeyVersion: 2,
  writeSignature: 'good',
  ...over,
});

const signatureItems = [
  signed('s1', 'Signed'),
  dto('s2', 'login', JSON.stringify({ name: 'Bare' })),
  signed('s3', 'Forged', { writeSignature: 'bad' }),
  signed('s4', 'Earlier', { writerKeyVersion: 1 }),
  signed('s5', 'Other', { writer: '70000000-0000-4000-8000-000000000002' }),
];

describe('what vouches for the grantor’s items', () => {
  it('checks each item’s write signature under the grantor’s key', async () => {
    const worker = fakeWorker();
    const api = { items: vi.fn(async () => ({ items: signatureItems, next: null })) };
    const signer = { bundle: bundleOf(7), keyVersion: 2, fingerprint: 'x' };
    const read = await readGrantorVault({ api, crypto: worker.crypto }, GRANT, () => false, signer);
    expect([...read!.signatures]).toEqual([
      ['s1', 'signed'],
      ['s2', 'unsigned'],
      ['s3', 'invalid'],
      ['s4', 'older'],
      ['s5', 'invalid'],
    ]);
    expect(worker.crypto.itemWriteVerify).toHaveBeenCalledWith(
      signer.bundle,
      expect.objectContaining({ owner: `user:${GRANTOR}`, id: 's1', writer: GRANTOR, writerKeyVersion: 2 }),
      'good',
    );
  });

  it('marks the items that carry no good signature', async () => {
    const worker = fakeWorker();
    const api = { items: vi.fn(async () => ({ items: signatureItems, next: null })), file: vi.fn() };
    const grant = { ...GRANT, grantor: 'lee@example.co', grantorKeys: keys(7) };
    renderWithIntl(<EmergencyVault grant={grant} api={api} crypto={worker.crypto} accountId="me" onClose={vi.fn()} />);
    await screen.findByRole('button', { name: 'Open Signed' });
    expect(screen.getByText('Not signed')).toBeInTheDocument();
    expect(screen.getAllByText('Wrong signature')).toHaveLength(2);
    expect(screen.getByText('Signature not checked')).toBeInTheDocument();
    // Nobody compared the key yet, so nothing is vouched for.
    expect(screen.getByText(/can't check that the server hands over what they really kept/)).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Key fingerprint of lee@example.co' })).toBeInTheDocument();
  });

  it('says when the key is the one compared in this browser, and when it is another', async () => {
    const worker = fakeWorker();
    const api = { items: vi.fn(async () => ({ items: signatureItems, next: null })), file: vi.fn() };
    const compared = fingerprintText(await fingerprintBytes(decodeB64(bundleOf(7))));
    rememberFingerprint('me', GRANTOR, compared);
    const show = (fill: number) => {
      const grant = { ...GRANT, grantor: 'lee@example.co', grantorKeys: keys(fill) };
      return renderWithIntl(
        <EmergencyVault grant={grant} api={api} crypto={worker.crypto} accountId="me" onClose={vi.fn()} />,
      );
    };
    const first = show(7);
    expect(await screen.findByText(/checked with the fingerprint you compared/)).toBeInTheDocument();
    first.unmount();
    // A server that hands over keys of its own making, and items signed with them.
    show(9);
    expect(await screen.findByText(/another fingerprint for lee@example.co/)).toBeInTheDocument();
    localStorage.clear();
  });

  it('keeps the fingerprint compared from the row of a person who named you', async () => {
    const worker = fakeWorker();
    const view = {
      grant: { grantorId: GRANTOR },
      grantorEmail: 'lee@example.co',
      contactKeys: null,
      grantorKeys: keys(7),
    } as unknown as GrantViewDto;
    renderWithIntl(<GrantorFingerprint view={view} accountId="me" crypto={worker.crypto} />);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Check the fingerprint of lee@example.co' }));
    const print = fingerprintText(await fingerprintBytes(decodeB64(bundleOf(7))));
    const groups = print.split(' ');
    await screen.findAllByRole('textbox');
    // Some groups are hidden and asked for, picked at random.
    for (const [at, group] of groups.entries()) {
      const box = screen.queryByLabelText(`Group ${at + 1}`);
      if (box) await user.type(box, group);
    }
    expect(await screen.findByText(/You compared the fingerprint of lee@example.co/)).toBeInTheDocument();
    expect(comparedFingerprint('me', GRANTOR)).toBe(print);
    localStorage.clear();
  });
});
