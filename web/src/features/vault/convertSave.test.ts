import { beforeEach, describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
import type { BatchRequest, ItemDto } from '@/api/types';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { type ConvertDeps, type ConvertRequest, ConvertSaveError, applyConversion, undoConversion } from './convertSave';
import { type ItemData, type VaultDeps, VaultStore, saveItem } from './vault';

const OWNER = 'user:00000000-0000-4000-8000-0000000000aa';
const NOW = new Date('2026-12-31T09:00:00Z');
const NEW_ID = '00000000-0000-4000-8000-0000000000e1';

function setup() {
  const batches: BatchRequest[] = [];
  const fail = { batch: false };
  let n = 0;
  const vault: VaultDeps = {
    api: {
      async putItem(dto: ItemDto) {
        return { item: dto, etag: null };
      },
      async putBatch(request) {
        if (fail.batch) throw new Error('offline');
        batches.push(request);
        return request.writes.map((write) => write.item);
      },
      async sync() {
        return { notModified: true, cursor: null };
      },
    },
    crypto,
    now: () => NOW,
    newId: () => `00000000-0000-4000-8000-${String(++n).padStart(12, '0')}`,
  };
  const store = new VaultStore();
  const deps: ConvertDeps = { vault, store, writable: () => true };
  const add = (kind: string, fields: ItemData) => saveItem(vault, store, { kind, owner: OWNER, fields });
  const data = (id: string) => store.items.get(id)?.data;
  return { deps, store, batches, fail, add, data, vault };
}

const request = (source: ConvertRequest['source'], kind: string, more: Partial<ConvertRequest> = {}): ConvertRequest => ({
  source,
  id: NEW_ID,
  kind,
  fields: { id: NEW_ID, name: 'New' },
  links: [],
  filesStay: false,
  ...more,
});

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock('u', new TextEncoder().encode('wrapped:u'), new Uint8Array(), new Uint8Array());
});

describe('applyConversion', () => {
  it('adds the new item, moves the links and trashes the old one in one batch', async () => {
    const { deps, batches, add, data, store } = setup();
    const source = await add('note', { name: 'Old' });
    const other = await add('login', { name: 'Other', links: [{ id: source.id }] });
    const linked = { ...source, data: { ...source.data, links: [{ id: other.id }] } };
    store.items.set(source.id, linked);

    await applyConversion(deps, request(linked, 'backup-codes', { links: [other.id] }));

    expect(batches).toHaveLength(1);
    expect(batches[0]?.writes).toHaveLength(3);
    expect(data(source.id)?.['trashedAt']).toBe(NOW.toISOString());
    expect(data(source.id)?.['links'] ?? []).toEqual([]);
    expect(data(other.id)?.['links']).toEqual([{ id: NEW_ID }]);
    expect(data(NEW_ID)?.['links']).toEqual([{ id: other.id }]);
  });

  it('keeps the login a code names, the way the code’s type can hold it', async () => {
    const { deps, add, data, store } = setup();
    const source = await add('note', { name: 'Old' });
    const login = await add('login', { name: 'Login', accountId: source.id });
    await applyConversion(deps, request(store.items.get(source.id)!, 'otp', { links: [login.id] }));
    expect(data(login.id)?.['accountId']).toBe(NEW_ID);
  });

  it('turns a login’s code into an ordinary link for a type that has no such name for it', async () => {
    const { deps, add, data, store } = setup();
    const source = await add('note', { name: 'Old' });
    const login = await add('login', { name: 'Login', accountId: source.id });
    await applyConversion(deps, request(store.items.get(source.id)!, 'card', { links: [login.id] }));
    expect(data(login.id)?.['accountId']).toBeUndefined();
    expect(data(login.id)?.['links']).toEqual([{ id: NEW_ID }]);
  });

  it('keeps a note with files, linked to the new item', async () => {
    const { deps, add, data } = setup();
    const source = await add('note', { name: 'Old' });
    await applyConversion(deps, request(source, 'login', { filesStay: true }));
    expect(data(source.id)?.['trashedAt']).toBeUndefined();
    expect(data(source.id)?.['links']).toEqual([{ id: NEW_ID }]);
    expect(data(NEW_ID)?.['links']).toEqual([{ id: source.id }]);
  });

  it('writes nothing for an item changed since the form was filled', async () => {
    const { deps, add, batches, store } = setup();
    const source = await add('note', { name: 'Old' });
    store.items.set(source.id, { ...source, revision: 2 });
    await expect(applyConversion(deps, request(source, 'login'))).rejects.toMatchObject({ reason: 'changed' });
    expect(batches).toEqual([]);
  });

  it('leaves the old item as it was when the write fails', async () => {
    const { deps, add, fail, data, store } = setup();
    const source = await add('note', { name: 'Old' });
    fail.batch = true;
    await expect(applyConversion(deps, request(source, 'login'))).rejects.toThrow('offline');
    expect(data(source.id)?.['trashedAt']).toBeUndefined();
    expect(store.items.has(NEW_ID)).toBe(false);
  });

  it('trashes the old item last when one request can’t take it all', async () => {
    const { deps, add, batches, data, store } = setup();
    const big = 'x'.repeat(3_000_000);
    const source = await add('note', { name: 'Old', text: big });
    const other = await add('login', { name: 'Other', links: [{ id: source.id }] });
    await applyConversion(deps, request(store.items.get(source.id)!, 'note', { fields: { id: NEW_ID, text: big }, links: [other.id] }));
    const written = batches.flatMap((batch) => batch.writes.map((write) => write.item.id));
    expect(written).toEqual([other.id, source.id]);
    expect(data(NEW_ID)).toBeDefined();
    expect(data(source.id)?.['trashedAt']).toBe(NOW.toISOString());
  });

  it('says that both exist when the old item can’t be trashed after the new one is saved', async () => {
    const { deps, add, fail, data } = setup();
    const big = 'x'.repeat(3_000_000);
    const source = await add('note', { name: 'Old', text: big });
    fail.batch = true;
    const failed = applyConversion(deps, request(source, 'note', { fields: { id: NEW_ID, text: big } }));
    await expect(failed).rejects.toBeInstanceOf(ConvertSaveError);
    await expect(failed).rejects.toMatchObject({ reason: 'both-exist' });
    expect(data(NEW_ID)).toBeDefined();
    expect(data(source.id)?.['trashedAt']).toBeUndefined();
  });
});

describe('the links the form can’t show', () => {
  it('carries a link to an item that is not in the vault, and an entry that can’t be read', async () => {
    const { deps, add, data, store } = setup();
    const away = '00000000-0000-4000-8000-0000000000f1';
    const account = '00000000-0000-4000-8000-0000000000f2';
    const unread = { later: 'entry' };
    const source = await add('login', { name: 'Old', links: [{ id: away, note: 'kept' }, unread], accountId: account });
    await applyConversion(deps, request(store.items.get(source.id)!, 'card'));
    expect(data(NEW_ID)?.['links']).toEqual([{ id: away, note: 'kept' }, { id: account }, unread]);
    expect(data(source.id)?.['links']).toEqual([unread]);
    expect(data(source.id)?.['accountId']).toBeUndefined();
  });
});

describe('a try after one whose answer was lost', () => {
  const login = async () => {
    const harness = setup();
    const { deps, add, store } = harness;
    const source = await add('login', { name: 'Old', username: 'made-up' });
    const code = await add('otp', { name: 'Code', linkedLoginId: source.id });
    const other = await add('login', { name: 'Other', accountId: source.id });
    const earlier = new Map<string, ItemData>();
    const before = new Map(store.items);
    const first = request(store.items.get(source.id)!, 'card', {
      links: [code.id, other.id],
      earlier,
      fields: { id: NEW_ID, name: 'New', brand: 'first' },
    });
    await applyConversion(deps, first);
    return { ...harness, first, before, source, code, other };
  };

  it('writes over the new item what the form holds now, and gives all of it back on undo', async () => {
    const { deps, data, batches, first, source, code, other } = await login();
    const written = batches.length;
    const { created, undo } = await applyConversion(deps, { ...first, fields: { id: NEW_ID, name: 'Edited' } });
    expect(created.data).toMatchObject({ name: 'Edited' });
    expect(data(NEW_ID)?.['name']).toBe('Edited');
    expect(data(NEW_ID)?.['brand']).toBeUndefined();
    expect(batches).toHaveLength(written);

    await undoConversion(deps, undo);
    expect(data(NEW_ID)).toBeUndefined();
    expect(data(source.id)?.['trashedAt']).toBeUndefined();
    expect(data(code.id)?.['linkedLoginId']).toBe(source.id);
    expect(data(other.id)?.['accountId']).toBe(source.id);
    expect(data(other.id)?.['links'] ?? []).toEqual([]);
  });

  it('does the same when the server says the id is taken before the vault has the item', async () => {
    const { deps, data, store, vault, first, before, source } = await login();
    const written = new Map(store.items);
    const read = (items: typeof written) => {
      store.items.clear();
      for (const [id, item] of items) store.items.set(id, item);
    };
    read(before);
    const putBatch = vault.api.putBatch;
    vault.api.putBatch = async () => {
      vault.api.putBatch = putBatch;
      throw new ApiError(409, { type: 'urn:kemlock:problem:stale-revision', title: 'taken', status: 409 });
    };
    deps.refresh = async () => {
      read(written);
      return true;
    };
    await applyConversion(deps, { ...first, fields: { id: NEW_ID, name: 'Edited' } });
    expect(data(NEW_ID)?.['name']).toBe('Edited');
    expect(data(source.id)?.['trashedAt']).toBe(NOW.toISOString());
  });

  it('finishes a change that stopped after the new item was saved', async () => {
    const { deps, add, fail, data, store } = setup();
    const big = 'x'.repeat(3_000_000);
    const source = await add('note', { name: 'Old', text: big });
    const other = await add('login', { name: 'Other', links: [{ id: source.id }] });
    const asked = request(store.items.get(source.id)!, 'note', {
      fields: { id: NEW_ID, text: big },
      links: [other.id],
      earlier: new Map(),
    });
    fail.batch = true;
    await expect(applyConversion(deps, asked)).rejects.toMatchObject({ reason: 'both-exist' });
    fail.batch = false;
    await applyConversion(deps, asked);
    expect(data(source.id)?.['trashedAt']).toBe(NOW.toISOString());
    expect(data(other.id)?.['links']).toEqual([{ id: NEW_ID }]);
  });
});

describe('undoConversion', () => {
  it('puts the old item and its links back and removes the new one', async () => {
    const { deps, add, data, store } = setup();
    const source = await add('note', { name: 'Old' });
    const other = await add('login', { name: 'Other', links: [{ id: source.id }] });
    const linked = { ...source, data: { ...source.data, links: [{ id: other.id }] } };
    store.items.set(source.id, linked);
    const { undo } = await applyConversion(deps, request(linked, 'card', { links: [other.id] }));

    await undoConversion(deps, undo);

    expect(store.items.has(NEW_ID)).toBe(false);
    expect(data(source.id)?.['trashedAt']).toBeUndefined();
    expect(data(source.id)?.['links']).toEqual([{ id: other.id }]);
    expect(data(other.id)?.['links']).toEqual([{ id: source.id }]);
  });

  it('takes nothing back once the new item has changed', async () => {
    const { deps, add, store, vault } = setup();
    const source = await add('note', { name: 'Old' });
    const { created, undo } = await applyConversion(deps, request(source, 'login'));
    await saveItem(vault, store, { existing: created, kind: created.kind, owner: created.owner, fields: { name: 'Edited' } });
    await expect(undoConversion(deps, undo)).rejects.toMatchObject({ reason: 'changed' });
    expect(store.items.has(NEW_ID)).toBe(true);
  });
});
