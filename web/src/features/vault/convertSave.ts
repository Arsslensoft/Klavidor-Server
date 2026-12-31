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
  /**
   * What each item held before the first try that set out to write it, by id. The form keeps it from
   * one try to the next, so that Undo gives back everything whichever try wrote it.
   */
  earlier?: Map<string, ItemData> | undefined;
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

/** The fields that make `other` stop naming any of `ids`. */
function dropFields(other: VaultItem, ...ids: string[]): ItemData | undefined {
  const gone = new Set(ids.map((id) => id.toLowerCase()));
  const fields: ItemData = {};
  const links = readLinks(other.data);
  if (links.some((held) => gone.has(held))) fields['links'] = writeLinks(other.data, links.filter((held) => !gone.has(held)));
  if (gone.has(accountLink(other.data) ?? '')) fields['accountId'] = undefined;
  if (gone.has(legacyLink(other.data) ?? '')) fields['linkedLoginId'] = undefined;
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

/**
 * The new item's body with the links the form chose, the one-way ones kept where the type has them.
 * What the form can't show goes over as it is, as the apps take it: a link to an item that isn't in
 * the vault right now, and an entry of `links` that can't be read.
 */
function createdFields(store: VaultStore, request: ConvertRequest): ItemData {
  const { source, kind, fields } = request;
  const chosen = new Set(request.links.map((id) => id.toLowerCase()));
  const here = new Set([...store.items.keys()].map((id) => id.toLowerCase()));
  for (const id of linksOf(source.data)) if (!here.has(id)) chosen.add(id);
  if (request.filesStay) chosen.add(source.id.toLowerCase());
  chosen.delete(request.id.toLowerCase());
  const out: ItemData = { ...fields };
  const account = accountLink(source.data);
  if (kind === 'login' && account !== undefined && chosen.delete(account)) out['accountId'] = account;
  const legacy = legacyLink(source.data);
  if (kind === 'otp' && legacy !== undefined && chosen.delete(legacy)) out['linkedLoginId'] = legacy;
  const links = writeLinks(source.data, chosen);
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

interface Write {
  item: VaultItem;
  fields: ItemData;
}

/**
 * The writes that move the links of the other items, as they are now, to the new one. One that is
 * done already is left out, so a try after one that stopped half way writes what is left.
 */
function linkWrites(deps: ConvertDeps, request: ConvertRequest): Write[] {
  const { source, id, kind } = request;
  const all = [...deps.store.items.values()];
  const chosen = new Set(request.links.map((other) => other.toLowerCase()));
  const linked = new Set(linkedItems(source, all).map((other) => other.id));
  const writes: Write[] = [];
  for (const other of all) {
    const picked = chosen.has(other.id.toLowerCase());
    // An earlier try may have linked one that the person has since taken out of the form.
    const touched = request.earlier?.has(other.id) === true;
    if (other.id === source.id || other.id === id || !(picked || touched || linked.has(other.id))) continue;
    if (other.data === null || other.held || !deps.writable(other)) continue;
    // One the form links to moves over to the new item; one the person took out of it lets go.
    const fields = picked ? relinkFields(other, source.id, id, kind) : dropFields(other, source.id, ...(touched ? [id] : []));
    if (fields) writes.push({ item: other, fields });
  }
  return writes;
}

/** Keeps what each item held before its first write. */
function remember(earlier: Map<string, ItemData>, writes: readonly Write[]): void {
  for (const { item, fields } of writes) earlier.set(item.id, { ...before(item, fields), ...earlier.get(item.id) });
}

/** What Undo needs, with every item at the revision it has now. */
function conversionOf(store: VaultStore, request: ConvertRequest, created: VaultItem): Conversion {
  return {
    sourceId: request.source.id,
    createdId: request.id,
    createdRevision: created.revision,
    changed: [...(request.earlier ?? [])].map(([id, held]) => ({ id, revision: store.items.get(id)?.revision ?? 0, before: held })),
  };
}

/** What a new item was made with and no form gives back: left as it is when a later try writes it. */
const STAMPS = new Set(['updatedAt', 'addedAt']);

/**
 * The fields that make the item an earlier try made hold `fields`, or undefined when it does. While
 * nothing else has written it, what the earlier try wrote and this one leaves out goes too.
 */
function rewrite(made: VaultItem, fields: ItemData): ItemData | undefined {
  const data = made.data ?? {};
  const out: ItemData = {};
  if (made.revision === 1) for (const key of Object.keys(data)) if (!STAMPS.has(key)) out[key] = undefined;
  Object.assign(out, fields);
  const same = Object.keys(out).every((key) => JSON.stringify(out[key]) === JSON.stringify(data[key]));
  return same ? undefined : out;
}

/**
 * The new item is there, from this try or an earlier one whose answer was lost: what the form holds
 * now is written over it, and whatever of the move is still to be done is done.
 */
async function finish(deps: ConvertDeps, request: ConvertRequest, made: VaultItem): Promise<{ created: VaultItem; undo: Conversion }> {
  const { store, vault } = deps;
  const { source } = request;
  const earlier = request.earlier as Map<string, ItemData>;
  // What the person typed since goes in first: it is saved, or the form stays with it.
  const changed = made.data === null ? undefined : rewrite(made, createdFields(store, request));
  const created = changed ? await saveItem(vault, store, inputFor(made, changed)) : made;
  const old = () => {
    const current = store.items.get(source.id);
    if (!current || current.data === null || current.held) return undefined;
    const done = request.filesStay ? linksOf(current.data).includes(request.id) : Boolean(current.data['trashedAt']);
    return done ? undefined : current;
  };
  const left = old();
  // Changed by someone while it was still in place: it is not put in the Trash unseen.
  if (left && left.revision !== source.revision) throw new ConvertSaveError('both-exist', created);
  const writes = linkWrites(deps, request);
  if (left) writes.push({ item: left, fields: oldFields(left, request, vault.now?.() ?? new Date()) });
  if (writes.length > 0) {
    remember(earlier, writes);
    try {
      await saveAll(deps, writes.map((write) => inputFor(write.item, write.fields)));
    } catch (error) {
      const read = uncertain(error) && deps.refresh !== undefined && (await deps.refresh());
      if (!read || old() || linkWrites(deps, request).length > 0) {
        if (old()) throw new ConvertSaveError('both-exist', created);
        throw error;
      }
    }
  }
  return { created, undo: conversionOf(store, request, created) };
}

/** In one request where it takes them all, else in several. */
async function saveAll(deps: ConvertDeps, inputs: SaveInput[]): Promise<void> {
  try {
    await saveBatch(deps.vault, deps.store, inputs);
  } catch (error) {
    if (!(error instanceof TooMuchAtOnceError)) throw error;
    await saveInTurn(deps, inputs);
  }
}

/**
 * Makes the new item and takes the old one out of its way. A failure leaves the old item as it was;
 * one after the new item is saved says that both exist.
 */
export async function applyConversion(
  deps: ConvertDeps,
  asked: ConvertRequest,
): Promise<{ created: VaultItem; undo: Conversion }> {
  const { store, vault } = deps;
  const request = { ...asked, earlier: asked.earlier ?? new Map<string, ItemData>() };
  const { source, id, kind, earlier } = request;
  // The old item first, and always as it was before any try.
  const trash = oldFields(source, request, vault.now?.() ?? new Date());
  remember(earlier, [{ item: source, fields: trash }]);
  const made = store.items.get(id);
  if (made) return finish(deps, request, made);
  const current = store.items.get(source.id);
  if (!current || current.revision !== source.revision) throw new ConvertSaveError('changed');

  const writes = [{ item: source, fields: trash }, ...linkWrites(deps, request)];
  remember(earlier, writes);
  const input: SaveInput = { id, kind, owner: source.owner, collectionId: source.collectionId, fields: createdFields(store, request) };
  const rest = writes.map((write) => inputFor(write.item, write.fields));
  /** The new item, when a write that failed is on the server all the same. */
  const landed = async (error: unknown): Promise<VaultItem | undefined> => {
    if (!uncertain(error) || !deps.refresh || !(await deps.refresh())) return undefined;
    const now = store.items.get(id);
    return now && now.data !== null ? now : undefined;
  };
  try {
    const [created] = await saveBatch(vault, store, [input, ...rest]);
    if (!created) throw new Error('the change wrote nothing');
    return { created, undo: conversionOf(store, request, created) };
  } catch (error) {
    if (!(error instanceof TooMuchAtOnceError)) {
      const created = await landed(error);
      if (created) return finish(deps, request, created);
      throw error;
    }
  }
  // Too much for one request: the new item first, so a failure never loses anything, and the old one
  // last, so that until then it is there as it was.
  let created: VaultItem;
  try {
    created = await saveItem(vault, store, input);
  } catch (error) {
    const found = await landed(error);
    if (found) return finish(deps, request, found);
    throw error;
  }
  try {
    await saveInTurn(deps, [...rest.slice(1), ...rest.slice(0, 1)]);
  } catch {
    throw new ConvertSaveError('both-exist', created);
  }
  return { created, undo: conversionOf(store, request, created) };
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
