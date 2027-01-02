// Devices and approval requests as the page works with them. The five words of a request are
// worked out here from its one-time public key; the server's `phrase` is never shown.
import type { DeviceEntryDto, DevicesApi, PendingApprovalDto } from '@/api/devices';
import type { Placement } from '@/api/placement';
import type { Proof } from '@/api/twoStep';
import type { DeviceKind } from '@/api/types';
import type { MessageId } from '@/i18n';
import '@/i18n/account';
import { approvalPhrase } from '@/lib/approvalPhrase';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { shownNetwork } from '@/lib/network';
import { withKeys } from '@/local/gate';
import { uuidBytes } from '@/sharing/bundle';
import type { SharingCrypto } from '@/sharing/crypto';

/**
 * Whether a vault of the account may also be kept on another server, where a sign-out here may not
 * reach. `null` is a server that federates nothing; `undefined` is a list that hasn't loaded or
 * couldn't be read, which is warned about rather than taken for a single server.
 */
export function keptElsewhere(placement: Placement | null | undefined): boolean {
  if (placement === undefined) return true;
  return placement?.vaults.some((vault) => vault.servers.length > 1) ?? false;
}

/** A request's key is a kx1 public key. */
export const KX1_PUBLIC_LEN = 1600;

export interface ApprovalRow {
  id: string;
  deviceName: string;
  deviceKind: DeviceKind;
  ip: string;
  ageSeconds: number;
  /** The five words, from the key. null when the server sent no usable key. */
  phrase: string | null;
  publicKey: Uint8Array | null;
  /** The request's key is not the one it was first listed with: it is denied, never approved. */
  changed?: boolean;
}

function keyOf(approval: PendingApprovalDto): Uint8Array | null {
  if (!approval.publicKey) return null;
  try {
    const key = decodeB64(approval.publicKey);
    return key.length === KX1_PUBLIC_LEN ? key : null;
  } catch {
    return null;
  }
}

export async function loadApprovals(
  api: Pick<DevicesApi, 'approvals'>,
  phraseOf: (key: Uint8Array) => Promise<string> = approvalPhrase,
): Promise<ApprovalRow[]> {
  const approvals = await api.approvals();
  dropLapsed();
  return Promise.all(
    approvals.map(async (approval) => {
      const publicKey = keyOf(approval);
      const changed = keyChanged(approval.id, approval.publicKey ?? '');
      return {
        id: approval.id,
        deviceName: approval.deviceName,
        deviceKind: approval.deviceKind,
        ip: shownNetwork(approval.ip),
        ageSeconds: approval.ageSeconds,
        phrase: publicKey ? await phraseOf(publicKey) : null,
        publicKey,
        ...(changed ? { changed } : {}),
      };
    }),
  );
}

/**
 * What a name may be written with to be shown, as in the server's mail (`mail_name`): letters of
 * other scripts can look like plain ones and spell a word that no comparison finds.
 */
const PLAIN_NAME = /^[A-Za-z0-9 .,'\u2019_()-]*$/;

/** The limits the mail has too: the words a device's name has, and no address or number to follow. */
const NAME_WORDS = 6;
const ADDRESS = /\.[A-Za-z]|(\.[^.]*){3}/;
const NUMBER = /\d([^A-Za-z\d]*\d){6}/;

/** Digits read as the letters they look like. */
const DIGITS = ['o', 'l', 'z', 'e', 'a', 's', 'g', 't', 'b', 'g'];

/** The letters and digits as a glance reads them: a `1` for an `l`, a `0` for an `o`. */
const asSeen = (text: string) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .replace(/\d/g, (digit) => DIGITS[Number(digit)] ?? digit)
    .replace(/i/g, 'l');

/**
 * As `asSeen`, with the pairs that read as one letter joined: `rn` as `m`, `vv` as `w`, `cl` as
 * `d`. Only within a run of letters, and only beside the comparison of the letters as they are:
 * the `r` that ends a word and the `n` that starts the next are two letters.
 */
const asJoined = (text: string) =>
  text
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .map((run) => asSeen(run.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/c[l1]/g, 'd')))
    .join('');

/**
 * The name the asking device gave itself, as a card may show it: none where it holds a word of a
 * waiting request, forwards or backwards, since the words are to be read on the new device and
 * nowhere here, none written with anything but plain letters, and none longer than a device's name
 * or holding an address or a number. Controls that reorder or hide text are taken out first, so
 * what is looked at is what is seen.
 */
export function shownName(name: string, rows: readonly ApprovalRow[]): string | undefined {
  const plain = name.replace(/[\p{Cc}\p{Cf}]/gu, '').trim();
  const count = plain.split(/[\s,_()-]+/).filter((word) => word !== '').length;
  if (!PLAIN_NAME.test(plain) || count > NAME_WORDS || ADDRESS.test(plain) || NUMBER.test(plain)) {
    return undefined;
  }
  const backwards = [...plain].reverse().join('');
  const words = rows.flatMap((row) => row.phrase?.split(/\s+/) ?? []).filter((word) => asSeen(word) !== '');
  const quotes = [plain, backwards].some((text) =>
    words.some((word) => asSeen(text).includes(asSeen(word)) || asJoined(text).includes(asJoined(word))),
  );
  return asSeen(plain) === '' || quotes ? undefined : plain;
}

/** Case, accents and spacing left out. */
const asTyped = (text: string) => text.normalize('NFKD').replace(/[\p{M}\s]/gu, '').toLowerCase();

/**
 * Whether `typed` are all the words of the request, in order, as worked out from its key. Only the
 * whole phrase is judged: no word is said to be right or wrong by itself.
 */
export function rightWords(row: ApprovalRow, typed: readonly string[]): boolean {
  return row.phrase !== null && asTyped(typed.join(' ')) === asTyped(row.phrase);
}

/** Wrong tries after which a request is denied. */
export const WORD_TRIES = 3;

/**
 * What is kept of a request while it waits. It is the request's, not the screen's: it outlives the
 * page, and a reload where the browser keeps storage.
 */
interface Kept {
  /** The one-time key as first listed. */
  key?: string;
  wrong: number;
  at: number;
}

const KEPT = 'kemlock.approval.';
/** A request lapses in minutes: whatever is this old is of none that waits. */
const KEPT_FOR_MS = 86_400_000;
const keptHere = new Map<string, Kept>();

/** What storage keeps under `name`, which every tab of this browser writes; undefined where unreadable. */
function stored(name: string): Kept | undefined {
  try {
    const value = JSON.parse(localStorage.getItem(name) ?? 'null') as Partial<Kept> | null;
    return typeof value?.wrong === 'number' && typeof value.at === 'number' ? (value as Kept) : undefined;
  } catch {
    // Storage that can't be read: what this page saw is all there is.
    return undefined;
  }
}

/** Read afresh each time: the tries are the request's, over every tab, so the higher count stands. */
function kept(requestId: string): Kept {
  const here = keptHere.get(requestId);
  const there = stored(KEPT + requestId);
  if (!here || !there) return there ?? here ?? { wrong: 0, at: Date.now() };
  const key = there.key ?? here.key;
  return {
    ...(key === undefined ? {} : { key }),
    wrong: Math.max(here.wrong, there.wrong),
    at: Math.min(here.at, there.at),
  };
}

function keep(requestId: string, what: Kept): void {
  keptHere.set(requestId, what);
  try {
    localStorage.setItem(KEPT + requestId, JSON.stringify(what));
  } catch {
    // Kept for as long as the page is.
  }
}

function dropLapsed(): void {
  try {
    for (const name of Object.keys(localStorage)) {
      // What can't be read goes too, and keeps none of the others from going.
      if (name.startsWith(KEPT) && Date.now() - (stored(name)?.at ?? 0) >= KEPT_FOR_MS) localStorage.removeItem(name);
    }
  } catch {
    // Nothing to tidy where storage fails.
  }
}

/** Whether the request is listed with another key than the first time it was seen. */
export function keyChanged(requestId: string, publicKey: string): boolean {
  const seen = kept(requestId);
  if (seen.key === undefined) keep(requestId, { ...seen, key: publicKey });
  return seen.key !== undefined && seen.key !== publicKey;
}

/** How many tries are left, or undefined where none was wrong yet. */
export function triesLeft(requestId: string): number | undefined {
  const { wrong } = kept(requestId);
  return wrong === 0 ? undefined : Math.max(0, WORD_TRIES - wrong);
}

/** Counts a wrong try and returns how many are left. */
export function wrongTry(requestId: string): number {
  const seen = kept(requestId);
  keep(requestId, { ...seen, wrong: seen.wrong + 1 });
  return Math.max(0, WORD_TRIES - seen.wrong - 1);
}

/**
 * Seals the root key to the request's key and sends it, with the fresh proof the server asks for.
 * Needs the key: no key, no approval.
 */
export async function approveRequest(
  deps: { api: Pick<DevicesApi, 'approve'>; crypto: SharingCrypto },
  row: ApprovalRow,
  accountId: string,
  proof?: Proof,
): Promise<void> {
  if (!row.publicKey) throw new Error('the request carries no public key to seal to');
  if (row.changed) throw new Error("the request's key changed");
  if (triesLeft(row.id) === 0) throw new Error('the request is out of tries');
  // The box is bound to my account and to this request (docs/crypto.md: aad = account id ‖
  // approval request id), so an answer can't be replayed onto another request.
  const aad = new Uint8Array(32);
  aad.set(uuidBytes(accountId), 0);
  aad.set(uuidBytes(row.id), 16);
  const key = row.publicKey;
  // Sealed and sent with the account's current keys held: never ones the server went back to.
  await withKeys(accountId, async () => {
    const sealed = await deps.crypto.sealRootKey(key, 'device-approval', aad);
    await deps.api.approve(row.id, encodeB64(sealed), proof);
  });
}

/** Has this browser keep its own copy of the root key, of the account's current keys only. */
export function trustThisBrowser(
  deps: {
    api: Pick<DevicesApi, 'putKeyCopy'>;
    crypto: Pick<SharingCrypto, 'wrapForThisDevice'>;
    /** The version of the keys the worker holds, which is the one the copy wraps. */
    keyVersion: () => Promise<number>;
  },
  accountId: string,
  deviceId: string,
): Promise<void> {
  return withKeys(accountId, async () => {
    const keyVersion = await deps.keyVersion();
    const wrapped = await deps.crypto.wrapForThisDevice({
      accountId: uuidBytes(accountId),
      deviceId: uuidBytes(deviceId),
      keyVersion,
    });
    await deps.api.putKeyCopy({ wrappedKey: encodeB64(wrapped), protection: 'web-crypto', keyVersion });
  });
}

/** Whether a device is one of Klavidor's own apps or Amethystora Vault: any kind but `other`. */
export function isKemlockApp(kind: DeviceKind): boolean {
  return kind !== 'other';
}

/** Whether a device keeps the items it has after it is signed out: an app does, a web page doesn't. */
export function keepsItems(kind: DeviceKind): boolean {
  return kind !== 'other' && kind !== 'kemlock-web';
}

/** What a row's menu can do. */
export type DeviceMenuAction = 'trust' | 'untrust' | 'sign-out';

/**
 * The items of a device row's menu, in order. A device that holds a trusted copy of the key can
 * always be taken off it, whatever its kind: the server keeps a copy for any device. Any other
 * device lists Trust this device. A trusted copy of the key is wrapped by a key only its device
 * holds, so this browser can start trusting itself but no other device: one that is not trusted
 * still lists Trust this device, which the screen shows off with the reason, because only that
 * app can turn it on.
 */
export function deviceMenu(device: { kind: DeviceKind; trusted: boolean; current: boolean }): DeviceMenuAction[] {
  return device.trusted ? ['untrust', 'sign-out'] : ['trust', 'sign-out'];
}

/** The message that names what kind of app a device is, for the devices list. */
export function deviceKindLabelId(kind: DeviceKind): MessageId {
  switch (kind) {
    case 'kemlock-android':
      return 'devices.kind.kemlockAndroid';
    case 'kemlock-ios':
      return 'devices.kind.kemlockIos';
    case 'kemlock-web':
      return 'devices.kind.kemlockWeb';
    case 'kemlock-browser':
      return 'devices.kind.kemlockBrowser';
    case 'kemlock-cli':
      return 'devices.kind.kemlockCli';
    case 'amethystora':
      return 'devices.kind.amethystora';
    default:
      return 'devices.kind.other';
  }
}

/**
 * Signs this browser out: the server forgets this device and its key copy, then the session ends
 * here, then the page goes to the sign-in. When the server can't be reached the browser still lets
 * go of its own session, so a person is never stuck signed in.
 */
export async function leaveThisBrowser(
  steps: {
    signOutDevice: (deviceId: string) => Promise<unknown>;
    endSession: () => Promise<unknown>;
    goToSignIn: () => Promise<unknown>;
  },
  deviceId: string | null,
): Promise<void> {
  if (deviceId) await steps.signOutDevice(deviceId).catch(() => undefined);
  await steps.endSession();
  await steps.goToSignIn();
}

/** The devices other than this one, newest sync first. */
export function otherDevices(devices: DeviceEntryDto[], currentId: string | null): DeviceEntryDto[] {
  return devices
    .filter((device) => !device.current && device.id !== currentId)
    .sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt));
}
