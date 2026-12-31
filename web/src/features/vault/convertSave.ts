// Saving a change of type (convert.ts): the new item in the old one's place, the links moved to it,
// and the old item to the Trash, in one batch that either does all of it or none. Undo takes the same
// steps back. The links move as the apps move them (kemlock-core lib/features/convert/apply.dart). No React in here: the writes are injected, so the order and the failures are tested
// with fakes.
//
// A note with files is not trashed: a file is kept by the server under one item's id, and only a note
// can hold it. The note stays and is linked to the new item.
import { isApiError, mayHaveLanded } from '@/api/errors';
import { onForget } from '@/app/forget';
import { inBatches, writeBytes } from '@/import/batches';
import { TooMuchAtOnceError } from '@/lib/errors';
import { saveBatch } from './batch';
import { renamedLinkFields } from './itemLinks';
import { accountLink, legacyLink, linkedItems, linksOf, readLinks, writeLinks } from './links';
import { type ItemData, type SaveInput, type VaultDeps, type VaultItem, type VaultStore, saveItem } from './vault';

export interface ConvertDeps {
  vault: VaultDeps;
  store: VaultStore;
  /** Reads the vault again after a write whose answer was lost: false when that can't be done. */
  refresh?: (() => Promise<boolean>) | undefined;
  /** Whether this person may change an item: one they may not keeps its link to the old one. */
  writable: (item: VaultItem) => boolean;
}

export interface ConvertRequest {
  /** The item as the new one was filled from it. */
  source: VaultItem;
  /** The id of the new item, chosen once: every try of one form makes one item. */
  id: string;
  kind: string;
  /** The new item's body: the draft with what the form wrote over it. */
  fields: ItemData;
  /** The ids the form links to. */
  links: readonly string[];
  /** The old item holds files: it is kept, not trashed. */
  filesStay: boolean;
}

/** What a change of type did, as Undo needs it: ids, revisions and link members, never content. */
export interface Conversion {
  sourceId: string;
  createdId: string;
  createdRevision: number;
  /** Every other write, the old item's first: what it held before and the revision it has now. */
  changed: Array<{ id: string; revision: number; before: ItemData }>;
}

export type ConvertFailure = 'changed' | 'both-exist';

/** `changed`: nothing was written. `both-exist`: the new item is saved and the old one is as it was. */
export class ConvertSaveError extends Error {
  constructor(
    readonly reason: ConvertFailure,
    readonly created?: VaultItem,
  ) {
    super(`the type was not changed: ${reason}`);
    this.name = 'ConvertSaveError';
  }
}

/**
 * The fields that make `other`, linked to the old item, link to the new one. A login's code and a
 * code's login are named one way and only by an item of that kind: any other becomes an ordinary link.
 */
export function relinkFields(other: VaultItem, oldId: string, newId: string, newKind: string): ItemData | undefined {
  const old = oldId.toLowerCase();
  const fields: ItemData = renamedLinkFields(other, oldId, newId) ?? {};
  if (accountLink(other.data) === old && newKind !== 'otp') fields['accountId'] = undefined;
  if (legacyLink(other.data) === old && newKind !== 'login') fields['linkedLoginId'] = undefined;
  const after: ItemData = { ...other.data, ...fields };
  if (!linksOf(after).includes(newId.toLowerCase())) fields['links'] = writeLinks(after, [...readLinks(after), newId]);
  return Object.keys(fields).length > 0 ? fields : undefined;
}

/** The fields that make `other` stop naming `oldId`. */
function dropFields(other: VaultItem, oldId: string): ItemData | undefined {
  const old = oldId.toLowerCase();
  const fields: ItemData = {};
  const links = readLinks(other.data);
  if (links.includes(old)) fields['links'] = writeLinks(other.data, links.filter((held) => held !== old));
  if (accountLink(other.data) === old) fields['accountId'] = undefined;
  if (legacyLink(other.data) === old) fields['linkedLoginId'] = undefined;
  return Object.keys(fields).length > 0 ? fields : undefined;
}

/**
 * What becomes of the old item: its links move to the new one, so it goes to the Trash without them.
 * A note with files stays, linked to the new item alone.
 */
function oldFields(source: VaultItem, request: ConvertRequest, now: Date): ItemData {
  const fields: ItemData = request.filesStay ? {} : { trashedAt: now.toISOString() };
  if (request.filesStay || source.data?.['links'] !== undefined) {
    fields['links'] = writeLinks(source.data, request.filesStay ? [request.id] : []);
  }
  if (legacyLink(source.data) !== undefined) fields['linkedLoginId'] = undefined;
  if (accountLink(source.data) !== undefined) fields['accountId'] = undefined;
  return fields;
}

/** The new item's body with the links the form chose, the one-way ones kept where the type has them. */
function createdFields(request: ConvertRequest): ItemData {
  const { source, kind, fields } = request;
  const chosen = new Set(request.links.map((id) => id.toLowerCase()));
  if (request.filesStay) chosen.add(source.id.toLowerCase());
  const out: ItemData = { ...fields };
  const account = accountLink(source.data);
  if (kind === 'login' && account !== undefined && chosen.delete(account)) out['accountId'] = account;
  const legacy = legacyLink(source.data);
  if (kind === 'otp' && legacy !== undefined && chosen.delete(legacy)) out['linkedLoginId'] = legacy;
  const links = writeLinks(fields, chosen);
  if (links === undefined) delete out['links'];
  else out['links'] = links;
  return out;
}

const LINK_MEMBERS = ['links', 'linkedLoginId', 'accountId'] as const;

/** What a write is about to change, as it is now. */
function before(item: VaultItem, fields: ItemData): ItemData {
  const out: ItemData = {};
  for (const member of [...LINK_MEMBERS, 'trashedAt']) if (member in fields) out[member] = item.data?.[member];
  return out;
}

const inputFor = (item: VaultItem, fields: ItemData): SaveInput => ({
  existing: item,
  kind: item.kind,
  owner: item.owner,
  fields,
});

const size = (input: SaveInput) => writeBytes({ ...input.existing?.data, ...input.fields });

/** Writes too long for one request, in several. */
async function saveInTurn(deps: ConvertDeps, inputs: SaveInput[]): Promise<void> {
  for (const batch of inBatches(inputs.map((input) => [input]), size)) await saveBatch(deps.vault, deps.store, batch);
}

/** Whether a failed write may be on the server all the same. */
const uncertain = (error: unknown): boolean =>
  mayHaveLanded(error) || isApiError(error, 'stale-revision') || isApiError(error, 'already-exists');

/**
 * Makes the new item and takes the old one out of its way. A failure leaves the old item as it was;
 * one after the new item is saved says that both exist.
 */
export async function applyConversion(
  deps: ConvertDeps,
  request: ConvertRequest,
): Promise<{ created: VaultItem; undo: Conversion }> {
  const { store, vault } = deps;
  const { source, id, kind } = request;
  const current = store.items.get(source.id);
  const made = store.items.get(id);
  if (!made && (!current || current.revision !== source.revision)) throw new ConvertSaveError('changed');

  const fields = createdFields(request);
  const all = [...store.items.values()];
  const writes: Array<{ item: VaultItem; fields: ItemData }> = [
    { item: source, fields: oldFields(source, request, vault.now?.() ?? new Date()) },
  ];
  const chosen = new Set(request.links.map((other) => other.toLowerCase()));
  const linked = new Set(linkedItems(source, all).map((other) => other.id));
  for (const other of all) {
    const picked = chosen.has(other.id.toLowerCase());
    if (other.id === source.id || other.id === id || !(picked || linked.has(other.id))) continue;
    if (other.data === null || other.held || !deps.writable(other)) continue;
    // One the form links to moves over to the new item; one the person took out of it lets go.
    const change = picked ? relinkFields(other, source.id, id, kind) : dropFields(other, source.id);
    if (change) writes.push({ item: other, fields: change });
  }
  const undo: Conversion = {
    sourceId: source.id,
    createdId: id,
    createdRevision: 1,
    changed: writes.map((write) => ({
      id: write.item.id,
      revision: write.item.revision + 1,
      before: before(write.item, write.fields),
    })),
  };
  // An earlier try's answer was lost and the vault, read since, holds what it wrote.
  if (made) {
    const restore = current ? [{ id: source.id, revision: current.revision, before: { trashedAt: undefined } }] : [];
    return { created: made, undo: { ...undo, createdRevision: made.revision, changed: restore } };
  }

  const input: SaveInput = { id, kind, owner: source.owner, collectionId: source.collectionId, fields };
  const rest = writes.map((write) => inputFor(write.item, write.fields));
  const landed = async (error: unknown): Promise<VaultItem | undefined> => {
    if (!uncertain(error) || !deps.refresh || !(await deps.refresh())) return undefined;
    const now = store.items.get(id);
    return now && now.data !== null ? now : undefined;
  };
  try {
    const [created] = await saveBatch(vault, store, [input, ...rest]);
    if (!created) throw new Error('the change wrote nothing');
    return { created, undo };
  } catch (error) {
    if (!(error instanceof TooMuchAtOnceError)) {
      const created = await landed(error);
      if (created) return { created, undo };
      throw error;
    }
  }
  // Too much for one request: the new item first, so a failure never loses anything, and the old one
  // last, so that until then it is there as it was.
  const created = await saveItem(vault, store, input);
  try {
    await saveInTurn(deps, [...rest.slice(1), ...rest.slice(0, 1)]);
  } catch {
    throw new ConvertSaveError('both-exist', created);
  }
  return { created, undo };
}

/** Puts the old item and the links back as they were, and removes the new item. */
export async function undoConversion(deps: ConvertDeps, conversion: Conversion): Promise<VaultItem> {
  const { store, vault } = deps;
  const created = store.items.get(conversion.createdId);
  const source = store.items.get(conversion.sourceId);
  // Neither is taken back once someone has changed the new item, or the old one is gone.
  if (!created || created.revision !== conversion.createdRevision || !source || source.data === null) {
    throw new ConvertSaveError('changed');
  }
  const inputs: SaveInput[] = [];
  for (const entry of conversion.changed) {
    const item = store.items.get(entry.id);
    if (!item || item.data === null || item.held) continue;
    if (item.revision === entry.revision || item.id === source.id) {
      inputs.push(inputFor(item, entry.before));
    } else {
      // Changed since: its other edits stay, and its link goes back to the old item.
      const change = renamedLinkFields(item, created.id, source.id);
      if (change) inputs.push(inputFor(item, change));
    }
  }
  // Items that name the new one without having been written here: a link made since.
  const listed = new Set(conversion.changed.map((entry) => entry.id));
  for (const other of linkedItems(created, [...store.items.values()])) {
    if (listed.has(other.id) || other.id === source.id || other.held || !deps.writable(other)) continue;
    const change = renamedLinkFields(other, created.id, source.id);
    if (change) inputs.push(inputFor(other, change));
  }
  try {
    await saveBatch(vault, store, inputs, [created]);
  } catch (error) {
    if (!uncertain(error) || !deps.refresh || !(await deps.refresh()) || store.items.has(created.id)) throw error;
  }
  return store.items.get(source.id) ?? source;
}

// ---- The change that can still be undone --------------------------------------------------------

let pending: Conversion | undefined;
const listeners = new Set<() => void>();

/** Keeps the last change for the new item's page to offer Undo; undefined takes the offer away. */
export function offerUndo(conversion: Conversion | undefined): void {
  pending = conversion;
  for (const listener of listeners) listener();
}

export const pendingUndo = (): Conversion | undefined => pending;

export function subscribeUndo(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

onForget(() => offerUndo(undefined));
