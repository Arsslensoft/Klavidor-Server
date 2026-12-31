// "Change type": what an item can become and the body of the new item, which the person checks in the
// type's own form before it is saved (convertSave.ts). The rules are the apps' (kemlock-core
// lib/features/convert), and both are held to one fixture (convert.fixture.json). What a type has no
// place for becomes a custom field or a note's line, so nothing is left out unsaid. Everything here
// is pure: nothing is written, kept or logged, and no value goes into an error.
import type { OtpValue } from '@/import/otpLink';
import { type FoundKey, type KeyField, armor, findKey } from './convertKeys';
import {
  type Code,
  type ConvertLabel,
  type LabelKey,
  LabelNames,
  NoteText,
  bareSecret,
  cardDigits,
  cardNumberIn,
  codeLines,
  datedCodes,
  emailIn,
  cardDates,
  expiryOf,
  fieldCodes,
  isCardNumber,
  isEmail,
  isIsoDate,
  isWebsite,
  labelName,
  lineCodes,
  normaliseSecret,
  otpUriIn,
  saysRecoveryCodes,
  serviceOfTitle,
  stripListMarker,
  sureCodes,
  trimAddress,
  urlsIn,
  usedOnLines,
} from './convertText';
import { RULE_KEYS, type RuleKey, readRule, sameRule, writtenRule } from './convertWebsites';
import { pgpSecretProtected } from './forms/keyMaterial';
import { itemNote } from './members';
import { isValidSecret, safeCodeOf } from './safeCode';
import type { ItemData } from './vault';
import { type WebsiteRule, readWebsites, writeWebsites } from './websites';

export { type ConvertLabel, type LabelKey, LABEL_KEYS } from './convertText';

export type ConvertKind =
  | 'login'
  | 'note'
  | 'code'
  | 'backupCodes'
  | 'card'
  | 'identity'
  | 'contact'
  | 'key'
  | 'safeCode'
  | 'file'
  | 'passkey';

/** The types an item can be changed to, in the order they are listed. */
export const CONVERT_TYPES = ['login', 'note', 'code', 'backupCodes', 'card', 'identity', 'key', 'contact'] as const;
export type TargetKind = (typeof CONVERT_TYPES)[number];

export type ConvertNotice = 'filesStay' | 'historyStays' | 'codesUnsure';
export type ConvertProblem = 'notConvertible' | 'nothingFound';

/** Why an item can't be changed. It names the problem only, never a value. */
export class ConvertError extends Error {
  constructor(readonly problem: ConvertProblem) {
    super(`the item cannot be changed: ${problem}`);
    this.name = 'ConvertError';
  }
}

export interface ConvertTarget {
  kind: TargetKind;
  /** Recognised in what the item holds. */
  suggested: boolean;
}

/** The parts of an item that are read. A `VaultItem` is one. */
export interface ConvertSource {
  kind: string;
  /** `space:<uuid>` for an item of a space. */
  owner?: string | undefined;
  data: ItemData | null;
}

/** What a key form's boxes are filled with. */
export interface KeyPaste {
  key: string;
  certificate?: string | undefined;
}

export interface Converted {
  /** The stored kind of the new item. */
  kind: string;
  /** Its body, without links: the save writes those (convertSave.ts). */
  data: ItemData;
  notices: ConvertNotice[];
  /** For a key: the text its form opens with. */
  paste?: KeyPaste | undefined;
}

// ---- Which items, which types ----------------------------------------------------------------

const KINDS: Record<string, ConvertKind> = {
  login: 'login',
  note: 'note',
  otp: 'code',
  'backup-codes': 'backupCodes',
  card: 'card',
  identity: 'identity',
  contact: 'contact',
  'ssh-key': 'key',
  'pgp-key': 'key',
  certificate: 'key',
  key: 'key',
  'safe-code': 'safeCode',
  file: 'file',
  passkey: 'passkey',
};

/** What a stored kind is to this feature; null for an account on a security key and for the apps' own data. */
export function convertKindOf(kind: string): ConvertKind | null {
  return Object.hasOwn(KINDS, kind) ? (KINDS[kind] ?? null) : null;
}

const filled = (value: unknown): boolean => Array.isArray(value) && value.length > 0;

/**
 * The types the item may become, before its content is looked at. None for a passkey, a file, an item
 * that can't be read or is in the Trash, and for what says which device it goes with (a note with a
 * security key's management key, a key on a card) or holds passkeys, which no other type can keep.
 * One that asks for the vault password again only becomes a type that can go on asking.
 */
export function allowedTypes(source: ConvertSource): TargetKind[] {
  const kind = convertKindOf(source.kind);
  const data = source.data;
  if (kind === null || kind === 'file' || kind === 'passkey' || data === null) return [];
  if (data['trashedAt'] || filled(data['passkeys'])) return [];
  if ((kind === 'note' && data['piv'] != null) || (kind === 'key' && data['card'] != null)) return [];
  if (kind === 'safeCode') return ['note'];
  // A contact is only ever one's own.
  const shared = source.owner?.startsWith('space:') === true;
  const asks = Boolean(data['reprompt']);
  return CONVERT_TYPES.filter((to) => to !== kind && !(shared && to === 'contact') && (!asks || CAN_ASK_AGAIN.has(to)));
}

/** Whether "Change type" is offered for what the item is. */
export const canConvert = (source: ConvertSource): boolean => allowedTypes(source).length > 0;

// ---- What an item holds -----------------------------------------------------------------------

/** One value of an item. */
interface Value {
  key: LabelKey;
  value: string;
  secret: boolean;
  /** The key of what this is a detail of, such as a document's issuing country. */
  of?: LabelKey | undefined;
  /** A note leaves it out, since another value already says it (an otpauth address names its account). */
  carried?: boolean | undefined;
}

interface Source {
  kind: ConvertKind;
  title: string;
  /** A note's text, or another item's note. */
  note: string;
  tags: string[] | undefined;
  pinned: boolean;
  /** Asks for the vault password again before the item is shown. */
  reprompt: unknown;
  spaceId: string | undefined;
  /** The custom fields as the item holds them. */
  fields: unknown[];
  rules: WebsiteRule[];
  codes: Code[];
  /** A key's private half, armoured. */
  armour: string | undefined;
  certificate: string | undefined;
  values: Value[];
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function str(data: Record<string, unknown>, key: string): string {
  const value = data[key];
  return typeof value === 'string' ? value : '';
}

const num = (data: ItemData, key: string): number | undefined => {
  const value = data[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
};

/** `MM/YYYY`, or the part there is. */
function monthText(month: number | undefined, year: number | undefined): string {
  const parts = [month === undefined ? '' : String(month).padStart(2, '0'), year === undefined ? '' : String(year)];
  return parts.filter((part) => part !== '').join('/');
}

function codesHeld(data: ItemData): Code[] {
  const held = data['codes'];
  if (!Array.isArray(held)) return [];
  return held.flatMap((entry): Code[] => {
    if (typeof entry === 'string') return entry === '' ? [] : [{ code: entry, used: false }];
    if (!isObject(entry) || typeof entry['code'] !== 'string') return [];
    return [{ ...entry, code: entry['code'], used: entry['used'] === true }];
  });
}

const DOCUMENT_KEYS = new Set<string>(['passport', 'driversLicence', 'idCard', 'taxNumber']);

/** `codeName` of the apps: what names a code that has no name. */
const codeName = (issuer: string, label: string): string => [issuer, label].filter((part) => part !== '').join(' · ');

/** The address that sets up a code, as the apps write it; undefined for a secret or type it can't say. */
export function otpUri(data: ItemData): string | undefined {
  const type = str(data, 'type') || 'totp';
  const secret = normaliseSecret(str(data, 'secret')).replace(/=/g, '');
  const algorithm = (str(data, 'algorithm') || 'SHA1').toUpperCase().replace(/-/g, '');
  if (!['totp', 'hotp', 'steam'].includes(type) || !isValidSecret(secret)) return undefined;
  if (!['SHA1', 'SHA256', 'SHA512'].includes(algorithm)) return undefined;
  const digits = type === 'steam' ? 5 : (num(data, 'digits') ?? 6);
  const last = type === 'hotp' ? `counter=${num(data, 'counter') ?? 0}` : `period=${num(data, 'period') ?? 30}`;
  const issuer = encodeURIComponent(str(data, 'issuer'));
  const label = encodeURIComponent(str(data, 'label'));
  const name = issuer === '' ? `${label}?` : `${issuer}:${label}?issuer=${issuer}&`;
  return `otpauth://${type}/${name}secret=${secret}&algorithm=${algorithm}&digits=${digits}&${last}`;
}

function dateOf(value: unknown): string {
  if (typeof value === 'string') return value.split('T')[0] ?? '';
  if (typeof value !== 'number' || !Number.isFinite(value) || Math.abs(value) > 8.64e15) return '';
  return new Date(value).toISOString().split('T')[0] ?? '';
}

function sourceOf(item: ConvertSource): Source {
  const data = item.data as ItemData;
  const kind = convertKindOf(item.kind) as ConvertKind;
  const values: Value[] = [];
  const add = (key: LabelKey, value: string, more: Partial<Value> = {}) => {
    if (value !== '') values.push({ key, value, secret: false, ...more });
  };
  const tags = Array.isArray(data['tags']) ? data['tags'].filter((tag): tag is string => typeof tag === 'string') : undefined;
  const source: Source = {
    kind,
    title: str(data, 'name'),
    note: itemNote(item.kind, data),
    tags,
    pinned: data['pinned'] === true || data['favorite'] === true,
    reprompt: data['reprompt'] || undefined,
    spaceId: str(data, 'spaceId') || undefined,
    fields: Array.isArray(data['fields']) ? data['fields'] : [],
    rules: [],
    codes: [],
    armour: undefined,
    certificate: undefined,
    values,
  };
  switch (kind) {
    case 'login':
      add('username', str(data, 'username'));
      add('password', str(data, 'password'), { secret: true });
      // An old import's one-time secret, which the form doesn't read.
      for (const old of ['totp', 'otp']) add('secret', str(data, old), { secret: true });
      source.rules = readWebsites(data);
      break;
    case 'note':
      source.title = str(data, 'title') || str(data, 'name');
      source.note = str(data, 'text');
      break;
    case 'code': {
      const issuer = str(data, 'issuer');
      const label = str(data, 'label');
      const uri = otpUri(data);
      const carried = uri !== undefined;
      source.title = str(data, 'name') || codeName(issuer, label);
      source.rules = readWebsites(data);
      add('username', label, { carried });
      if (str(data, 'name') !== '' && str(data, 'name') !== issuer) add('issuer', issuer, { carried });
      add('secret', uri ?? str(data, 'secret'), { secret: true });
      if (uri === undefined) {
        add('type', str(data, 'type'));
        add('algorithm', str(data, 'algorithm'));
        for (const key of ['digits', 'period', 'counter'] as const) add(key, String(num(data, key) ?? ''));
      }
      break;
    }
    case 'backupCodes': {
      const service = str(data, 'serviceName');
      const name = str(data, 'name');
      source.title = name || service;
      source.rules = readWebsites(data);
      source.codes = codesHeld(data);
      // A line says the service when the title alone would not give it back.
      if ((name !== '' && name !== service) || serviceOfTitle(source.title) !== service) add('service', service);
      break;
    }
    case 'card':
      add('cardholder', str(data, 'cardholder'));
      add('number', str(data, 'number'), { secret: true });
      add('brand', str(data, 'brand'));
      add('expires', monthText(num(data, 'expMonth'), num(data, 'expYear')));
      add('validFrom', monthText(num(data, 'validFromMonth'), num(data, 'validFromYear')));
      add('cvv', str(data, 'code'), { secret: true });
      add('pin', str(data, 'pin'), { secret: true });
      break;
    case 'identity': {
      const own = ['title', 'givenName', 'middleName', 'familyName', 'company', 'email', 'phone', 'username', 'birthDate'] as const;
      for (const key of own) add(key, str(data, key));
      const address = isObject(data['address']) ? data['address'] : {};
      for (const line of Array.isArray(address['lines']) ? address['lines'] : []) add('address', typeof line === 'string' ? line : '');
      for (const key of ['city', 'region', 'postalCode', 'country'] as const) add(key, str(address, key));
      for (const document of Array.isArray(data['documents']) ? data['documents'] : []) {
        if (!isObject(document)) continue;
        const held = str(document, 'type');
        const type = (DOCUMENT_KEYS.has(held) ? held : 'document') as LabelKey;
        add(type, str(document, 'number'), { secret: true });
        if (type === 'document' && held !== 'other') add('type', held, { of: type });
        for (const key of ['issuingCountry', 'issuingAuthority', 'issuedOn', 'expiresOn'] as const) {
          add(key, str(document, key), { of: type });
        }
      }
      break;
    }
    case 'contact':
      add('company', str(data, 'company'));
      add('email', str(data, 'email'));
      add('phone', str(data, 'phone'));
      for (const line of str(data, 'address').split(/\r\n|\r|\n/)) add('address', line.trim());
      add('publicKey', str(data, 'public'));
      add('sourceEmail', str(data, 'sourceEmail'));
      add('fingerprint', str(data, 'checkedFingerprint'));
      add('checkedOn', dateOf(data['checkedAt']));
      if (Array.isArray(data['checkedAddresses'])) add('checkedAddresses', data['checkedAddresses'].join(', '));
      break;
    case 'key': {
      const pgp = str(data, 'kind') === 'pgp' || str(data, 'algorithm') === 'pgp';
      const own = str(data, 'private');
      if (own !== '') source.armour = armor(pgp ? 'PGP PRIVATE KEY BLOCK' : 'PRIVATE KEY', own);
      else add('publicKey', str(data, 'public'));
      // The armour doesn't say an SSH key is one.
      if (!pgp && str(data, 'kind') === 'ssh') add('keyKind', 'ssh');
      add('expires', str(data, 'expiresOn'));
      source.certificate = str(data, 'certificate').trim() || undefined;
      break;
    }
    case 'safeCode': {
      const code = safeCodeOf(data);
      add('secret', code.secret, { secret: true });
      add('period', String(code.period));
      add('wordlist', code.wordlist);
      break;
    }
  }
  return source;
}

// ---- A source while a draft is made of it ------------------------------------------------------

/** Whether a custom field's value can be read into a form: a text or hidden one of the person's own. */
function readableField(entry: unknown): entry is { name: string; value: string } {
  if (!isObject(entry) || entry['adminField'] !== undefined) return false;
  if (entry['kind'] !== 'text' && entry['kind'] !== 'hidden') return false;
  return typeof entry['name'] === 'string' && typeof entry['value'] === 'string' && entry['value'] !== '';
}

/** The most websites a form takes; any more of the source's are kept as fields, the lines of others in the note. */
const MOST_WEBSITES = 50;

type Valid = (value: string) => boolean;

/** What a target takes leaves, and what is left is carried. */
class Reading {
  readonly names: LabelNames;
  text: NoteText;
  fields: unknown[];
  values: Value[];
  rules: WebsiteRule[];
  codes: Code[];
  /** Words that have no label of their own, kept in the new item's note. */
  readonly kept: string[] = [];

  constructor(
    readonly source: Source,
    label?: ConvertLabel,
  ) {
    this.names = new LabelNames(label);
    this.text = new NoteText(source.note);
    this.fields = [...source.fields];
    this.values = [...source.values];
    this.rules = [...source.rules];
    this.codes = [...source.codes];
  }

  fieldIndex(key: LabelKey, valid?: Valid): number {
    return this.fields.findIndex(
      (field) => readableField(field) && this.names.says(field.name, key) && (!valid || valid(field.value)),
    );
  }

  /**
   * The value of `key`, which leaves where it was: the source's own, else a custom field, else a line of
   * the note before the line `before`.
   */
  take(key: LabelKey, valid?: Valid, before?: number): string | undefined {
    const held = this.values.findIndex((value) => value.key === key && !value.of && (!valid || valid(value.value)));
    if (held >= 0) return this.values.splice(held, 1)[0]?.value;
    const field = this.fieldIndex(key, valid);
    if (field >= 0) return (this.fields.splice(field, 1)[0] as { value: string }).value;
    return this.text.take(this.names.of(key), valid, before);
  }

  /** Every value of `key`: the source's own when it has any, else those of the fields and the note. */
  takeAll(key: LabelKey, valid?: Valid): string[] {
    const own = (value: Value) => value.key === key && !value.of && (!valid || valid(value.value));
    const out = this.values.filter(own).map((value) => value.value);
    if (out.length > 0) {
      this.values = this.values.filter((value) => !own(value));
      return out;
    }
    const named = (field: unknown): field is { name: string; value: string } =>
      readableField(field) && this.names.says(field.name, key) && (!valid || valid(field.value));
    const fromFields = this.fields.filter(named).map((field) => field.value);
    this.fields = this.fields.filter((field) => !named(field));
    return [...fromFields, ...this.text.takeAll(this.names.of(key), valid)];
  }

  /** Drops what says `value` again under `key`. */
  forget(key: LabelKey, value: string): void {
    this.values = this.values.filter((held) => !(held.key === key && !held.of && held.value === value));
    this.fields = this.fields.filter((field) => !(readableField(field) && this.names.says(field.name, key) && field.value === value));
    this.text.take(this.names.of(key), (said) => said === value);
  }

  /** Whether a custom field or a line of the note gives `key` a value. */
  says(key: LabelKey, valid?: Valid): boolean {
    return this.fieldIndex(key, valid) >= 0 || this.text.find(this.names.of(key), valid) !== undefined;
  }

  /**
   * Takes the custom field at `index`, whose value is now `key`'s; a name that isn't one of `key`'s
   * stays in the note, at `at` among the names kept.
   */
  use(index: number, key: LabelKey, at = this.kept.length): void {
    const taken = this.fields.splice(index, 1)[0] as { name: string };
    const name = taken.name.trim();
    if (name !== '' && !this.names.says(name, key)) this.kept.splice(at, 0, name);
  }

  keyFields(): KeyField[] {
    return this.fields.flatMap((field, index) => (readableField(field) ? [{ index, value: field.value }] : []));
  }
}

// ---- One-time secrets --------------------------------------------------------------------------

/** A secret found: an otpauth address read into `otp`, or a bare `secret`; `consume` takes it out of where it was. */
interface FoundOtp {
  otp?: OtpValue | undefined;
  secret?: string | undefined;
  consume: () => void;
}

/** An otpauth address anywhere, else a labelled secret or a note that is only one. */
function findOtp(reading: Reading): FoundOtp | undefined {
  const { values, fields, names } = reading;
  for (const [index, value] of values.entries()) {
    if (value.key !== 'secret') continue;
    const found = otpUriIn(value.value);
    if (!found) continue;
    const whole = found.end - found.start === value.value.trim().length;
    return { otp: found.otp, consume: () => void (whole && values.splice(index, 1)) };
  }
  for (const [index, field] of fields.entries()) {
    if (!readableField(field)) continue;
    const found = otpUriIn(field.value);
    if (!found) continue;
    // A field that says more than the address stays.
    const whole = found.end - found.start === field.value.trim().length;
    return { otp: found.otp, consume: () => (whole ? reading.use(index, 'secret') : undefined) };
  }
  for (const [index, line] of reading.text.entries()) {
    const found = otpUriIn(line);
    if (found) return { otp: found.otp, consume: () => reading.text.cut(index, [found], names.of('secret')) };
  }
  for (const [index, value] of values.entries()) {
    const secret = normaliseSecret(value.value);
    if (value.key === 'secret' && isValidSecret(secret)) {
      return { secret: secret.replace(/=/g, ''), consume: () => void values.splice(index, 1) };
    }
  }
  for (const [index, field] of fields.entries()) {
    if (!readableField(field) || !names.says(field.name, 'secret')) continue;
    const secret = bareSecret(field.value, true);
    if (secret) return { secret, consume: () => reading.use(index, 'secret') };
  }
  for (const [index] of reading.text.entries()) {
    const said = reading.text.labelled(index);
    if (!said || !names.says(said.name, 'secret')) continue;
    const secret = bareSecret(said.value, true);
    if (secret) return { secret, consume: () => reading.text.drop(index) };
  }
  const secret = bareSecret(reading.text.original);
  return secret ? { secret, consume: () => reading.text.clear() } : undefined;
}

// ---- The types on offer -----------------------------------------------------------------------

function hasAddress(reading: Reading): boolean {
  if (reading.says('website', isWebsite)) return true;
  for (const [, line] of reading.text.entries()) if (urlsIn(line).length > 0) return true;
  return false;
}

function hasUser(reading: Reading): boolean {
  if (reading.says('username') || reading.says('email', isEmail)) return true;
  for (const [, line] of reading.text.entries()) if (isEmail(stripListMarker(line).text)) return true;
  return false;
}

function looksLikeCodes(reading: Reading): boolean {
  return (
    reading.says('codes') ||
    sureCodes(reading.text, reading.names).codes.length >= 2 ||
    (saysRecoveryCodes(reading.source.title) && reading.text.original.trim() !== '')
  );
}

function looksLikeCard(reading: Reading): boolean {
  if (reading.says('number', isCardNumber)) return true;
  for (const [, line] of reading.text.entries()) if (cardNumberIn(line)) return true;
  return false;
}

const count = (reading: Reading, keys: readonly LabelKey[]): number => keys.filter((key) => reading.says(key)).length;

function looksLikeIdentity(reading: Reading): boolean {
  const person = count(reading, ['givenName', 'middleName', 'familyName', 'fullName', 'birthDate', 'address', 'postalCode']);
  const other = count(reading, ['title', 'company', 'phone', 'email', 'city', 'region', 'country']);
  return person > 0 && person + other >= 2;
}

function looksLikeContact(reading: Reading): boolean {
  const reach = count(reading, ['phone', 'email']);
  const who = count(reading, ['fullName', 'givenName', 'familyName', 'company', 'address']);
  return reach > 0 && reach + who >= 2;
}

/** The types whose items the apps can ask for the vault password again. */
const CAN_ASK_AGAIN: ReadonlySet<ConvertKind> = new Set(['login', 'note', 'code', 'backupCodes', 'card', 'identity']);

/** Past this much text nothing is suggested from what it says, only a key that is the whole of it. */
const MOST_SUGGESTED = 256 * 1024;

/**
 * The types the item can become: those its content says it is first, marked suggested, then the
 * others. A code and a key are offered only where a secret or a key is found. Whether the person may
 * change the item (read-only, secrets hidden) is the page's to say.
 */
export async function convertTargets(item: ConvertSource): Promise<ConvertTarget[]> {
  const allowed = allowedTypes(item);
  if (allowed.length === 0) return [];
  const reading = new Reading(sourceOf(item));
  const key = allowed.includes('key') && (await findKey(reading.text.original, reading.keyFields())) !== undefined;
  const code = allowed.includes('code') && findOtp(reading) !== undefined;
  const long = reading.text.original.length > MOST_SUGGESTED;
  const suggested: Record<TargetKind, () => boolean> = {
    key: () => key,
    code: () => code,
    login: () => reading.says('password') || (hasAddress(reading) && hasUser(reading)),
    backupCodes: () => !key && looksLikeCodes(reading),
    card: () => looksLikeCard(reading),
    identity: () => looksLikeIdentity(reading),
    contact: () => looksLikeContact(reading),
    note: () => false,
  };
  const targets = allowed
    .filter((to) => (to !== 'key' || key) && (to !== 'code' || code))
    .map((to) => ({ kind: to, suggested: long && to !== 'key' ? false : suggested[to]() }));
  return [...targets.filter((target) => target.suggested), ...targets.filter((target) => !target.suggested)];
}

// ---- The new item -----------------------------------------------------------------------------

export interface Making {
  id: string;
  /** Epoch ms. */
  now: number;
  label: ConvertLabel;
}

interface Built {
  kind: string;
  data: ItemData;
  unsure?: boolean | undefined;
  paste?: KeyPaste | undefined;
}

interface Field {
  name: string;
  value: string;
  kind: 'text' | 'hidden';
}

const field = (name: string, value: string, secret: boolean): Field => ({
  name: name.trim(),
  value,
  kind: secret ? 'hidden' : 'text',
});

const nameOf = (value: Value, label: ConvertLabel): string =>
  value.of ? `${label(value.of)} ${label(value.key)}` : label(value.key);

/** A body without the members that have nothing in them. */
function body(members: ItemData): ItemData {
  const out: ItemData = {};
  for (const [key, value] of Object.entries(members)) {
    if (value === undefined || (key === 'fields' && !filled(value))) continue;
    out[key] = value;
  }
  return out;
}

const websiteMembers = (rules: WebsiteRule[]): ItemData => (rules.length === 0 ? {} : { ...writeWebsites(rules) });

/**
 * What every draft is given: its id, the time it was made, and the tags, pin, space and the wish to be
 * asked for the password again, carried over. Every type's body keeps them.
 */
function marks(reading: Reading, making: Making): ItemData {
  const { tags, pinned, reprompt, spaceId } = reading.source;
  return { id: making.id, tags, pinned: pinned ? true : undefined, reprompt, spaceId, addedAt: making.now };
}

/** When the codes were used, for a type whose codes keep no time. */
function usedOn(reading: Reading): Value | undefined {
  const lines = usedOnLines(reading.codes);
  return lines.length === 0 ? undefined : { key: 'usedOn', value: lines.join('\n'), secret: true };
}

/** The custom fields and note of a draft, once its form has taken what it has a place for. */
function carried(reading: Reading, label: ConvertLabel): { fields: unknown[]; note: string | undefined } {
  const { armour, certificate } = reading.source;
  const values: Value[] = [...reading.values, ...reading.rules.map(ruleValue)];
  if (reading.codes.length > 0) values.push({ key: 'codes', value: codeLines(reading.codes).join(', '), secret: true });
  const dates = usedOn(reading);
  if (dates) values.push(dates);
  if (armour !== undefined) values.push({ key: 'privateKey', value: armour, secret: true });
  if (certificate !== undefined) values.push({ key: 'certificate', value: certificate, secret: false });
  const added: Field[] = [];
  const long: string[] = [];
  for (const value of values) {
    const name = nameOf(value, label);
    // A field's box holds one line, so a longer text goes to the note.
    if (!value.secret && value.value.includes('\n')) long.push(`${name}:\n${value.value}`);
    else added.push(field(name, value.value, value.secret));
  }
  const note = [reading.text.rest(), reading.kept.join('\n'), ...long].filter((part) => part.trim() !== '').join('\n\n');
  return { fields: [...reading.fields, ...added], note: note === '' ? undefined : note };
}

const ruleValue = (rule: WebsiteRule): Value => ({ ...writtenRule(rule), secret: false });

/**
 * Takes into `rules` what the custom fields and then the lines of the note say of websites, in that
 * order, while the form has room.
 */
function takeRules(reading: Reading, rules: WebsiteRule[]): void {
  const keys = new Map<string, RuleKey>();
  for (const key of RULE_KEYS) for (const name of reading.names.of(key)) keys.set(name, key);
  /** Whether the rule was taken: one the form already has says no more. */
  const take = (name: string, value: string): boolean => {
    const key = keys.get(labelName(name));
    const rule = key === undefined ? undefined : readRule(key, value);
    if (!rule) return false;
    if (rules.some((held) => sameRule(held, rule))) return true;
    if (rules.length >= MOST_WEBSITES) return false;
    rules.push(rule);
    return true;
  };
  reading.fields = reading.fields.filter((entry) => !(readableField(entry) && take(entry.name, entry.value)));
  for (const [index] of reading.text.entries()) {
    const said = reading.text.labelled(index);
    if (said && said.value !== '' && take(said.name, said.value)) reading.text.drop(index);
  }
}

/** The source's websites, those labelled, and with `anyAddress` every http(s) address of the note. */
function takeWebsites(reading: Reading, anyAddress = false): WebsiteRule[] {
  const rules = reading.rules.slice(0, MOST_WEBSITES);
  const seen = new Set(reading.rules.map((rule) => rule.uri));
  reading.rules = reading.rules.slice(MOST_WEBSITES);
  takeRules(reading, rules);
  if (!anyAddress) return rules;
  for (const rule of rules) seen.add(rule.uri);
  // A rule that couldn't be read says its address too, and that is no ordinary website.
  const unread = new Set([...reading.names.of('websiteRule'), ...reading.names.of('neverFill')]);
  for (const [index, line] of reading.text.entries()) {
    const said = reading.text.labelled(index);
    if (said && unread.has(labelName(said.name))) continue;
    const found = urlsIn(line);
    if (found.length === 0) continue;
    for (const { url } of found) {
      if (seen.has(url) || rules.length >= MOST_WEBSITES) continue;
      seen.add(url);
      rules.push({ uri: url, match: 'default' });
    }
    // A line that is only the address leaves; an address in a sentence leaves the sentence as it is.
    const first = found[0]?.url as string;
    if (trimAddress(stripListMarker(line).text) === first && seen.has(first)) reading.text.drop(index);
  }
  return rules;
}

/** A line that is only an email address. */
function emailLine(text: NoteText): string | undefined {
  for (const [index, line] of text.entries()) {
    const bare = stripListMarker(line).text;
    if (!isEmail(bare)) continue;
    text.drop(index);
    return bare;
  }
  return undefined;
}

/** The first email address of the note; its line leaves when it says no more. */
function anyEmail(text: NoteText): string | undefined {
  for (const [index, line] of text.entries()) {
    const email = emailIn(line);
    if (email === undefined) continue;
    if (stripListMarker(line).text === email) text.drop(index);
    return email;
  }
  return undefined;
}

/** The person's name in one, from its parts or a contact's name. */
function personName(reading: Reading): string | undefined {
  const parts = (['givenName', 'middleName', 'familyName'] as const).flatMap((key) => reading.take(key) ?? []);
  if (parts.length > 0) return parts.join(' ');
  return reading.source.kind === 'contact' && reading.source.title !== '' ? reading.source.title : undefined;
}

function login(reading: Reading, making: Making): Built {
  let username = reading.take('username');
  let said: LabelKey = 'username';
  if (username === undefined) {
    username = reading.take('email', isEmail);
    said = 'email';
  }
  // A password after a second user name in the note is that user's, not this one's.
  const next = username === undefined ? undefined : reading.text.another(reading.names.of(said), username);
  const password = reading.take('password', undefined, next);
  const sites = takeWebsites(reading, true);
  username ??= emailLine(reading.text);
  const rest = carried(reading, making.label);
  return {
    kind: 'login',
    data: body({
      ...marks(reading, making),
      name: reading.source.title,
      username,
      password,
      ...websiteMembers(sites),
      note: rest.note,
      fields: rest.fields,
    }),
  };
}

/** The longest text a note's form takes beside another item's note (kemlock-core `noteTextLimit`). */
const NOTE_LIMIT = 10_000;

function note(reading: Reading, making: Making): Built {
  const { label } = making;
  const { source, codes } = reading;
  const hidden: Field[] = [];
  const plain: Value[] = [];
  for (const value of [...reading.values.filter((held) => !held.carried), ...reading.rules.map(ruleValue)]) {
    if (value.secret) hidden.push(field(nameOf(value, label), value.value, true));
    else plain.push(value);
  }
  let block = codes.length > 0 ? codeLines(codes).join('\n') : [source.armour, source.certificate].filter(Boolean).join('\n');
  const moved = new Set<Value>();
  // A value of several lines goes under its name, after those that fit on one.
  const compose = () => {
    const kept = plain.filter((value) => !moved.has(value));
    const lines = kept.filter((value) => !value.value.includes('\n')).map((value) => `${nameOf(value, label)}: ${value.value}`);
    const long = kept.filter((value) => value.value.includes('\n')).map((value) => `${nameOf(value, label)}:\n${value.value}`);
    return [block, lines.join('\n'), ...long, source.note].filter((part) => part.trim() !== '').join('\n\n');
  };
  let text = compose();
  // What the note has no room for is kept in a hidden field, where a change back finds it.
  if (text.length > NOTE_LIMIT && block !== '') {
    if (codes.length > 0) {
      hidden.push(field(label('codes'), codeLines(codes).join(', '), true));
      block = '';
    } else if (source.armour !== undefined) {
      hidden.push(field(label('privateKey'), source.armour, true));
      block = source.certificate ?? '';
    }
    text = compose();
  }
  // Then the longest of the other values, until the note fits.
  for (const value of [...plain].sort((a, b) => b.value.length - a.value.length)) {
    if (text.length <= NOTE_LIMIT) break;
    moved.add(value);
    text = compose();
  }
  if (text.length > NOTE_LIMIT && block !== '') {
    hidden.push(field(label('certificate'), block, true));
    block = '';
    text = compose();
  }
  const dates = usedOn(reading);
  if (dates) hidden.push(field(nameOf(dates, label), dates.value, true));
  const long = plain.filter((value) => moved.has(value)).map((value) => field(nameOf(value, label), value.value, false));
  return {
    kind: 'note',
    data: body({ ...marks(reading, making), title: source.title, text, fields: [...reading.fields, ...hidden, ...long] }),
  };
}

function code(reading: Reading, making: Making): Built {
  const found = findOtp(reading);
  if (!found) throw new ConvertError('nothingFound');
  found.consume();
  const { title } = reading.source;
  let read: OtpValue & { name: string | undefined };
  if (found.otp) {
    const { issuer, label: account } = found.otp;
    reading.forget('username', account);
    const named = title !== '' && title !== issuer && title !== account && title !== codeName(issuer, account);
    read = { ...found.otp, name: named ? title : undefined };
  } else {
    const issuer = reading.take('issuer') ?? title;
    const account = reading.take('username') ?? reading.take('account') ?? '';
    const algorithm = reading.take('algorithm', (value) => ['SHA1', 'SHA256', 'SHA512'].includes(value));
    const digits = reading.take('digits', (value) => value === '6' || value === '8');
    const period = reading.take('period', (value) => /^\d+$/.test(value) && Number(value) > 0);
    read = {
      type: 'totp',
      name: title === '' || title === issuer ? undefined : title,
      issuer,
      label: account,
      secret: found.secret as string,
      algorithm: (algorithm ?? 'SHA1') as OtpValue['algorithm'],
      digits: Number(digits ?? '6'),
      period: Number(period ?? '30'),
    };
  }
  const sites = takeWebsites(reading);
  const rest = carried(reading, making.label);
  return {
    kind: 'otp',
    data: body({
      ...marks(reading, making),
      type: read.type,
      name: read.name,
      issuer: read.issuer,
      label: read.label,
      secret: read.secret,
      algorithm: read.algorithm,
      digits: read.digits,
      period: read.period,
      counter: read.counter,
      note: rest.note,
      ...websiteMembers(sites),
      fields: rest.fields,
    }),
  };
}

function backupCodes(reading: Reading, making: Making): Built {
  let codes = reading.codes;
  reading.codes = [];
  if (codes.length === 0) {
    const at = reading.fieldIndex('codes', (value) => fieldCodes(value).length > 0);
    if (at >= 0) codes = fieldCodes((reading.fields.splice(at, 1)[0] as { value: string }).value);
  }
  const sites = takeWebsites(reading);
  const service = reading.take('service');
  let unsure = false;
  if (codes.length === 0) {
    let found = sureCodes(reading.text, reading.names);
    // A note's lines are then taken as they are, to be checked; another item's note stays where it is.
    if (found.codes.length === 0 && reading.source.kind === 'note') {
      found = lineCodes(reading.text);
      unsure = found.codes.length > 0;
    }
    codes = found.codes;
    for (const line of found.lines) reading.text.drop(line);
  }
  const dated = reading.fieldIndex('usedOn', (value) => datedCodes(codes, value) !== undefined);
  if (dated >= 0) codes = datedCodes(codes, (reading.fields.splice(dated, 1)[0] as { value: string }).value) as Code[];
  const { title } = reading.source;
  const rest = carried(reading, making.label);
  return {
    kind: 'backup-codes',
    unsure,
    data: body({
      ...marks(reading, making),
      name: service !== undefined && title !== '' && title !== service ? title : undefined,
      serviceName: service ?? serviceOfTitle(title),
      codes,
      note: rest.note,
      ...websiteMembers(sites),
      fields: rest.fields,
    }),
  };
}

const isSecurityCode = (value: string) => /^\d{3,4}$/.test(value);
const isPin = (value: string) => /^\d{3,12}$/.test(value);
const isExpiry = (value: string) => expiryOf(value) !== undefined;

function card(reading: Reading, making: Making): Built {
  const cardholder = reading.take('cardholder') ?? reading.take('fullName') ?? personName(reading);
  let number = reading.take('number', isCardNumber);
  if (number === undefined) {
    for (const [index, line] of reading.text.entries()) {
      const found = cardNumberIn(line);
      if (!found) continue;
      number = found.digits;
      reading.text.cut(index, [found], reading.names.of('number'));
      break;
    }
  }
  const validFrom = reading.take('validFrom', isExpiry);
  const expires = reading.take('expires', isExpiry);
  let expiry = expires === undefined ? undefined : expiryOf(expires);
  let from = validFrom === undefined ? undefined : expiryOf(validFrom);
  if (number !== undefined) {
    // A date named as the expiry, else the only date no name stands before; a date a card is valid
    // from is never the expiry.
    const dates = cardDates(reading.text, reading.names);
    const alone = dates.filter((date) => date.key === undefined);
    const ends = expiry ? undefined : (dates.find((date) => date.key === 'expires') ?? (alone.length === 1 ? alone[0] : undefined));
    const begins = from ? undefined : dates.find((date) => date.key === 'validFrom');
    if (ends) expiry = { month: ends.month, year: ends.year };
    if (begins) from = { month: begins.month, year: begins.year };
    const labels = new Set([...reading.names.of('expires'), ...reading.names.of('validFrom')]);
    const taken = [ends, begins].flatMap((date) => date ?? []).sort((a, b) => a.start - b.start);
    for (const line of new Set(taken.map((date) => date.line))) {
      reading.text.cut(line, taken.filter((date) => date.line === line), labels);
    }
  }
  const brand = reading.take('brand');
  const cvv = reading.take('cvv', isSecurityCode);
  const pin = reading.take('pin', isPin);
  const rest = carried(reading, making.label);
  return {
    kind: 'card',
    data: body({
      ...marks(reading, making),
      name: reading.source.title,
      cardholder,
      number: number === undefined ? undefined : cardDigits(number),
      brand,
      expMonth: expiry?.month,
      expYear: expiry?.year,
      code: cvv,
      pin,
      validFromMonth: from?.month,
      validFromYear: from?.year,
      note: rest.note,
      fields: rest.fields,
    }),
  };
}

/** An address from up to three lines and its other parts; undefined when it holds nothing. */
function addressOf(lines: string[], parts: Record<string, string | undefined>): ItemData | undefined {
  const kept = lines.map((line) => line.trim()).filter((line) => line !== '');
  const address: ItemData = {};
  if (kept.length > 0) address['lines'] = kept.length >= 3 ? [...kept.slice(0, 2), kept.slice(2).join(', ')] : kept;
  for (const [key, value] of Object.entries(parts)) if (value !== undefined && value.trim() !== '') address[key] = value.trim();
  return Object.keys(address).length > 0 ? address : undefined;
}

function identity(reading: Reading, making: Making): Built {
  const title = reading.take('title');
  let givenName = reading.take('givenName');
  let middleName = reading.take('middleName');
  let familyName = reading.take('familyName');
  if (givenName === undefined && middleName === undefined && familyName === undefined) {
    const full = reading.take('fullName') ?? reading.take('cardholder');
    const whole = full ?? (reading.source.kind === 'contact' ? reading.source.title : undefined);
    const parts = whole?.split(/\s+/).filter((part) => part !== '') ?? [];
    if (parts.length === 2 || parts.length === 3) {
      givenName = parts[0];
      middleName = parts.length === 3 ? parts[1] : undefined;
      familyName = parts[parts.length - 1];
    } else if (full !== undefined) {
      if (parts.length === 1) givenName = full;
      else reading.values.push({ key: 'fullName', value: full, secret: false });
    }
  }
  const company = reading.take('company');
  let email = reading.take('email', isEmail);
  const username = reading.take('username');
  if (email === undefined && username !== undefined && isEmail(username)) email = username;
  email ??= anyEmail(reading.text);
  const phone = reading.take('phone');
  const birthDate = reading.take('birthDate', isIsoDate);
  const lines = reading.takeAll('address');
  const address = addressOf(lines, {
    city: reading.take('city'),
    region: reading.take('region'),
    postalCode: reading.take('postalCode'),
    country: reading.take('country'),
  });
  const rest = carried(reading, making.label);
  return {
    kind: 'identity',
    data: body({
      ...marks(reading, making),
      name: reading.source.title,
      title,
      givenName,
      middleName,
      familyName,
      company,
      email,
      phone,
      username,
      birthDate,
      address,
      note: rest.note,
      fields: rest.fields,
    }),
  };
}

function contact(reading: Reading, making: Making): Built {
  const name = reading.source.title;
  if (reading.source.kind === 'identity') {
    const full = personName(reading);
    if (full !== undefined && full !== name) reading.values.push({ key: 'fullName', value: full, secret: false });
  }
  if (reading.source.kind === 'card') reading.forget('cardholder', name);
  const company = reading.take('company');
  const email = reading.take('email', isEmail) ?? reading.take('username', isEmail) ?? anyEmail(reading.text);
  const phone = reading.take('phone');
  const lines = reading.takeAll('address');
  const city = reading.take('city');
  const postalCode = reading.take('postalCode');
  const region = reading.take('region');
  const country = reading.take('country');
  const locality = [postalCode, city].filter((part) => part !== undefined).join(' ');
  const address = [...lines, locality, region, country].filter((part) => part !== undefined && part !== '').join('\n');
  const rest = carried(reading, making.label);
  return {
    kind: 'contact',
    data: body({
      ...marks(reading, making),
      // A contact is never in a space.
      spaceId: undefined,
      name,
      source: 'manual',
      company,
      email,
      phone,
      address: address === '' ? undefined : address,
      note: rest.note,
      fields: rest.fields,
    }),
  };
}

const saysSsh = (value: string) => value.toLowerCase() === 'ssh';

async function key(reading: Reading, making: Making): Promise<Built> {
  // A key said to be an SSH one has no certificate, which then stays where it is.
  const forcedSsh = reading.says('keyKind', saysSsh);
  const found: FoundKey | undefined = await findKey(reading.text.original, reading.keyFields(), { certificate: !forcedSsh });
  if (!found) throw new ConvertError('nothingFound');
  reading.text = new NoteText(found.text);
  // The later field first, so that the earlier keeps its place.
  const used: Array<{ index: number; key: LabelKey }> = [];
  if (found.field !== undefined) used.push({ index: found.field, key: 'privateKey' });
  if (found.certificateField !== undefined) used.push({ index: found.certificateField, key: 'certificate' });
  for (const { index, key: said } of used.sort((a, b) => b.index - a.index)) reading.use(index, said, 0);
  const read = found.key;
  reading.take('keyKind', saysSsh);
  // A PGP key holds its own expiry: a date beside it stays in the note.
  const pgp = read.type === 'pgp' || (read.type === 'unread' && read.form === 'pgp-key');
  const expiresOn = pgp ? undefined : reading.take('expires', isIsoDate);
  const certificate = found.certificate;
  const title = reading.source.title;
  const comment = read.type === 'ssh' ? (read.comment ?? '') : '';
  if (comment !== '' && title !== '' && comment !== title) reading.kept.push(comment);
  const rest = carried(reading, making.label);

  let kind: string;
  let members: ItemData = {};
  let paste: KeyPaste;
  if (read.type === 'unread') {
    kind = read.form;
    paste = { key: read.paste };
  } else if (read.type === 'pgp') {
    kind = 'pgp-key';
    members = {
      kind: 'pgp',
      algorithm: 'pgp',
      private: read.private,
      protected: pgpSecretProtected(read.private) ? true : undefined,
      origin: 'imported',
    };
    paste = { key: armor('PGP PRIVATE KEY BLOCK', read.private) };
  } else {
    const signing = certificate !== undefined;
    kind = signing ? 'certificate' : 'ssh-key';
    members = { kind: signing ? 'signing' : 'ssh', ...read.material, origin: 'imported', certificate };
    paste = { key: armor('PRIVATE KEY', read.material.private), certificate };
  }
  return {
    kind,
    paste,
    data: body({
      ...marks(reading, making),
      name: title !== '' ? title : comment,
      ...members,
      note: rest.note,
      expiresOn,
      fields: rest.fields,
    }),
  };
}

const BUILDERS: Record<TargetKind, (reading: Reading, making: Making) => Built | Promise<Built>> = {
  login,
  note,
  code,
  backupCodes,
  card,
  identity,
  key,
  contact,
};

/** Whether an item keeps earlier versions or passwords, which stay with it. */
function hasHistory(data: ItemData): boolean {
  return filled(data['history']) || filled(data['previousPasswords']) || filled(data['passwordHistory']);
}

/**
 * The new item of type `to` made from `item`: the person checks it in the type's form before it is
 * saved. Its space, tags, pin and custom fields are carried; its links are left out (convertSave.ts
 * writes them). Throws a `ConvertError`.
 */
export async function convertEntry(item: ConvertSource, to: TargetKind, making: Making): Promise<Converted> {
  if (!allowedTypes(item).includes(to)) throw new ConvertError('notConvertible');
  const built = await BUILDERS[to](new Reading(sourceOf(item), making.label), making);
  const held = item.data as ItemData;
  const notices: ConvertNotice[] = [];
  if (item.kind === 'note' && filled(held['attachments'])) notices.push('filesStay');
  if (hasHistory(held)) notices.push('historyStays');
  if (built.unsure) notices.push('codesUnsure');
  return { kind: built.kind, data: built.data, notices, ...(built.paste ? { paste: built.paste } : {}) };
}

const KEY_KINDS = new Set(['ssh-key', 'pgp-key', 'certificate']);
// With the expiry date, so that an emptied box stays empty.
const KEY_MEMBERS = ['kind', 'algorithm', 'bits', 'private', 'public', 'certificate', 'origin', 'protected', 'fingerprint', 'expiresOn'];

/**
 * The body to save: the draft with what the form wrote over it. What a form owns and left out (the
 * fields and links it was emptied of, a key it was given another of) does not come back from the draft.
 */
export function withForm(converted: Converted, written: ItemData): ItemData {
  const out: ItemData = { ...converted.data };
  delete out['fields'];
  delete out['links'];
  if (KEY_KINDS.has(converted.kind)) for (const member of KEY_MEMBERS) delete out[member];
  // A form that wrote the websites anew has no use for the old list of them, which would bring them back.
  if (('websites' in written || 'uris' in written) && !('urls' in written)) delete out['urls'];
  return { ...out, ...written };
}
