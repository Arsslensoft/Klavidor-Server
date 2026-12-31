// Free text read for what an item's form takes (convert.ts): a note's lines, the labels on them, and
// the shapes of an address, a card number, a secret and a recovery code. The rules are the apps'
// (kemlock-core lib/features/convert). Every pattern walks its text in linear time, since a note can
// be huge. Nothing here logs or throws.
import { normaliseWebsite } from '@/features/reports/sites';
import { type OtpValue, parseOtp } from '@/import/otpLink';
import { luhn } from './forms/cardBrand';
import { isValidSecret } from './safeCode';

/** The keys a value is named by: a label of the client, and the words a note uses for it. */
export const LABEL_KEYS = [
  'account',
  'address',
  'algorithm',
  'birthDate',
  'brand',
  'cardholder',
  'certificate',
  'checkedAddresses',
  'checkedOn',
  'city',
  'codes',
  'company',
  'counter',
  'country',
  'cvv',
  'digits',
  'document',
  'driversLicence',
  'email',
  'expires',
  'expiresOn',
  'familyName',
  'fingerprint',
  'fullName',
  'givenName',
  'idCard',
  'issuedOn',
  'issuer',
  'issuingAuthority',
  'issuingCountry',
  'keyKind',
  'middleName',
  'neverFill',
  'number',
  'passport',
  'password',
  'period',
  'phone',
  'pin',
  'postalCode',
  'privateKey',
  'publicKey',
  'region',
  'secret',
  'service',
  'sourceEmail',
  'taxNumber',
  'title',
  'type',
  'usedOn',
  'username',
  'validFrom',
  'website',
  'websiteRule',
  'wordlist',
] as const;
export type LabelKey = (typeof LABEL_KEYS)[number];

/** The label a value without a place gets as a custom field or a note's line. */
export type ConvertLabel = (key: LabelKey) => string;

// English and French, folded as `labelName` folds them, beside the key itself.
const WORDS: Partial<Record<LabelKey, readonly string[]>> = {
  username: ['user name', 'user', 'user id', 'login', 'login name', 'identifiant', "nom d'utilisateur", 'utilisateur', 'pseudo'],
  email: ['e-mail', 'mail', 'email address', 'e-mail address', 'courriel', 'adresse e-mail', 'adresse email', 'adresse mail'],
  password: ['pass', 'passwd', 'pwd', 'mot de passe', 'mdp'],
  website: ['web site', 'site', 'site web', 'url', 'link', 'web', 'lien', 'adresse web'],
  usedOn: ['used on', 'utilise le', 'utilises le'],
  neverFill: ['never fill', 'never fill on', 'ne jamais remplir', 'ne jamais remplir sur'],
  websiteRule: ['website rule', 'regle de site', 'regle du site'],
  number: ['card number', 'card no', 'card', 'numero', 'numero de carte', 'carte', 'n° de carte', 'no de carte'],
  cardholder: ['card holder', 'holder', 'name on card', 'titulaire', 'titulaire de la carte', 'nom sur la carte'],
  expires: ['expiry', 'expiration', 'expiry date', 'expiration date', 'exp', 'valid thru', 'valid until', 'good thru', "date d'expiration", 'expire le', 'expire'],
  validFrom: ['valid from', 'valable a partir de', 'valide a partir du', 'debut de validite'],
  cvv: ['cvc', 'cvv2', 'cvc2', 'security code', 'code de securite', 'cryptogramme', 'cryptogramme visuel'],
  pin: ['pin code', 'code pin', 'code secret'],
  brand: ['card type', 'marque', 'type de carte', 'reseau'],
  secret: [
    'totp',
    '2fa',
    'mfa',
    'key',
    'cle',
    'otp',
    'secret key',
    'setup key',
    'setup code',
    'setup secret',
    'manual key',
    'manual entry key',
    'manual entry code',
    'authenticator key',
    'authenticator secret',
    'totp key',
    'totp secret',
    'otp key',
    'otp secret',
    '2fa key',
    '2fa secret',
    '2fa setup key',
    'mfa key',
    'mfa secret',
    'two-factor key',
    'two factor key',
    'cle secrete',
    'cle de configuration',
    'cle de configuration manuelle',
    "cle d'authentification",
    'cle manuelle',
    'cle totp',
    'cle 2fa',
    'code de configuration',
    'secret totp',
    'secret 2fa',
  ],
  codes: ['recovery codes', 'recovery code', 'backup codes', 'backup code', 'codes de recuperation', 'code de recuperation', 'codes de secours', 'code de secours'],
  title: ['civility', 'civilite'],
  givenName: ['given name', 'first name', 'firstname', 'prenom'],
  middleName: ['middle name', 'deuxieme prenom', 'second prenom'],
  familyName: ['family name', 'last name', 'lastname', 'surname', 'nom de famille', 'nom'],
  fullName: ['full name', 'name', 'nom complet'],
  company: ['organisation', 'organization', 'societe', 'entreprise', 'employer', 'employeur'],
  phone: ['phone number', 'telephone', 'tel', 'mobile', 'portable', 'numero de telephone', 'gsm'],
  address: ['adresse', 'street', 'rue', 'postal address', 'adresse postale'],
  city: ['ville', 'town'],
  region: ['state', 'province', 'etat'],
  postalCode: ['postal code', 'zip', 'zip code', 'code postal'],
  country: ['pays'],
  birthDate: ['birth date', 'birthday', 'date of birth', 'dob', 'date de naissance', 'ne le'],
  keyKind: ['key type', 'key kind', 'type de cle'],
  issuer: ['emetteur'],
  account: ['compte'],
  publicKey: ['public key', 'cle publique'],
  privateKey: ['private key', 'cle privee'],
  certificate: ['certificat'],
};

const PLAIN: Record<string, string> = {
  à: 'a', á: 'a', â: 'a', ã: 'a', ä: 'a', å: 'a', ç: 'c', è: 'e', é: 'e', ê: 'e', ë: 'e', ì: 'i', í: 'i', î: 'i', ï: 'i',
  ñ: 'n', ò: 'o', ó: 'o', ô: 'o', õ: 'o', ö: 'o', ù: 'u', ú: 'u', û: 'u', ü: 'u', ÿ: 'y', '’': "'",
};

/** Lower case and without accents, one code unit for one, so a place found in it is the same place in `text` (NFC). */
function fold(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charAt(i);
    const lower = unit.toLowerCase();
    const one = lower.length === 1 ? lower : unit;
    out += PLAIN[one] ?? one;
  }
  return out;
}

/** The longest text taken for a label. */
const MAX_LABEL = 60;

/** A label or a field's name as it is compared. */
export function labelName(name: string): string {
  return fold(name.normalize('NFC'))
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^[*_ ]+|(?<![*_ .])[*_ .]+$/g, '');
}

/** The names each key goes by, the client's own label among them. */
export class LabelNames {
  private readonly known = new Map<LabelKey, Set<string>>();

  constructor(private readonly label?: ConvertLabel) {}

  of(key: LabelKey): Set<string> {
    let names = this.known.get(key);
    if (!names) {
      names = new Set([labelName(key), ...(WORDS[key] ?? []), ...(this.label ? [labelName(this.label(key))] : [])]);
      this.known.set(key, names);
    }
    return names;
  }

  /** Whether `name` says `key`. */
  says(name: string, key: LabelKey): boolean {
    return name.length <= MAX_LABEL && this.of(key).has(labelName(name));
  }
}

// ---- Lines ------------------------------------------------------------------------------------

const LINE_BREAK = /\r\n|\r|\n/;

/** Without blank lines at its ends, and with one where there were several. */
export function tidyText(text: string): string {
  const out: string[] = [];
  for (const line of text.split(LINE_BREAK)) {
    if (line.trim() !== '') out.push(line);
    else if (out.length > 0 && out[out.length - 1] !== '') out.push('');
  }
  while (out.length > 0 && out[out.length - 1] === '') out.pop();
  return out.join('\n');
}

const MARKER = /^\s*(?:\d{1,3}[.)](?=\s)|[-*](?=\s)|•|\[[ xX]?\])\s*/;

/** A line without its list marker (`1.`, `1)`, `-`, `*`, `•`, `[ ]`, `[x]`); `used` when the marker was `[x]`. */
export function stripListMarker(line: string): { text: string; used: boolean } {
  let text = line;
  let used = false;
  for (let i = 0; i < 2; i += 1) {
    const mark = MARKER.exec(text)?.[0];
    if (mark === undefined) break;
    if (mark.toLowerCase().includes('[x]')) used = true;
    text = text.slice(mark.length);
  }
  return { text: text.trim(), used };
}

export interface Labelled {
  name: string;
  value: string;
}

/** The `label: value` or `label = value` a line says. */
export function labelledLine(line: string): Labelled | undefined {
  const text = stripListMarker(line).text;
  const at = text.search(/[:=]/);
  if (at <= 0 || at > MAX_LABEL) return undefined;
  return { name: text.slice(0, at).trim(), value: text.slice(at + 1).trim() };
}

/**
 * A note's text read line by line: what a reader takes out of it leaves, and the rest stays in its
 * order. The labelled lines are indexed once, so looking a label up does not walk the note again.
 */
export class NoteText {
  private readonly lines: Array<string | null>;
  private readonly labels = new Map<number, Labelled | null>();
  /** The lines with a value, by the name of their label, in order. */
  private index: Map<string, Set<number>> | undefined;
  private changed = false;

  constructor(readonly original: string) {
    this.lines = original === '' ? [] : original.split(LINE_BREAK);
  }

  get length(): number {
    return this.lines.length;
  }

  /** The line at `index`; null once taken. */
  line(index: number): string | null {
    return this.lines[index] ?? null;
  }

  /** The lines that are left, with their place. */
  *entries(): Generator<[number, string]> {
    for (let i = 0; i < this.length; i += 1) {
      const line = this.line(i);
      if (line !== null) yield [i, line];
    }
  }

  labelled(index: number): Labelled | undefined {
    let known = this.labels.get(index);
    if (known === undefined) {
      const line = this.line(index);
      known = line === null ? null : (labelledLine(line) ?? null);
      this.labels.set(index, known);
    }
    return known ?? undefined;
  }

  private nameAt(index: number): string | undefined {
    const said = this.labelled(index);
    return said && said.value !== '' ? labelName(said.name) : undefined;
  }

  private byName(): Map<string, Set<number>> {
    if (!this.index) {
      this.index = new Map();
      for (let i = 0; i < this.length; i += 1) {
        const name = this.nameAt(i);
        if (name === undefined) continue;
        const lines = this.index.get(name);
        if (lines) lines.add(i);
        else this.index.set(name, new Set([i]));
      }
    }
    return this.index;
  }

  drop(index: number): void {
    if (this.index) {
      const name = this.nameAt(index);
      if (name !== undefined) this.index.get(name)?.delete(index);
    }
    this.lines[index] = null;
    this.labels.set(index, null);
    this.changed = true;
  }

  clear(): void {
    this.lines.fill(null);
    this.labels.clear();
    this.index = undefined;
    this.changed = true;
  }

  /**
   * Takes `spans`, in their order in the line, out of a line. The line goes when nothing is left of
   * it, or only one of `labels`, the names of what was taken: any other words stay.
   */
  cut(index: number, spans: ReadonlyArray<{ start: number; end: number }>, labels: ReadonlySet<string>): void {
    const line = this.line(index) ?? '';
    let next = '';
    let from = 0;
    for (const { start, end } of [...spans, { start: line.length, end: line.length }]) {
      next = `${next.trimEnd()} ${line.slice(from, start).trimStart()}`;
      from = end;
    }
    next = next.trim();
    const bare = stripListMarker(next).text;
    const label =
      bare.length <= MAX_LABEL && (bare.endsWith(':') || bare.endsWith('=')) && labels.has(labelName(bare.slice(0, -1)));
    if (bare === '' || label) {
      this.drop(index);
    } else {
      this.lines[index] = next;
      this.labels.delete(index);
      this.index = undefined;
      this.changed = true;
    }
  }

  /** The first line labelled with one of `names` whose value isn't `value`, or `length` when there is none. */
  another(names: ReadonlySet<string>, value: string): number {
    return this.find(names, (said) => said !== value)?.index ?? this.length;
  }

  /**
   * The value of the first line labelled with one of `names` that `valid` takes, when it is before the
   * line `before`; the line leaves the text.
   */
  take(names: ReadonlySet<string>, valid?: (value: string) => boolean, before = this.length): string | undefined {
    const found = this.find(names, valid);
    if (!found || found.index >= before) return undefined;
    this.drop(found.index);
    return found.value;
  }

  find(names: ReadonlySet<string>, valid?: (value: string) => boolean): { index: number; value: string } | undefined {
    const index = this.byName();
    let first: { index: number; value: string } | undefined;
    for (const name of names) {
      for (const at of index.get(name) ?? []) {
        if (first && at >= first.index) break;
        const value = this.labelled(at)?.value ?? '';
        if (valid && !valid(value)) continue;
        first = { index: at, value };
        break;
      }
    }
    return first;
  }

  /** The values of every line labelled with one of `names` that `valid` takes; the lines leave the text. */
  takeAll(names: ReadonlySet<string>, valid?: (value: string) => boolean): string[] {
    const index = this.byName();
    const found: Array<{ at: number; value: string }> = [];
    for (const name of names) {
      for (const at of index.get(name) ?? []) {
        const value = this.labelled(at)?.value ?? '';
        if (!valid || valid(value)) found.push({ at, value });
      }
    }
    found.sort((a, b) => a.at - b.at);
    for (const { at } of found) this.drop(at);
    return found.map((line) => line.value);
  }

  /** What is left: the text exactly as it was when nothing was taken. */
  rest(): string {
    return this.changed ? tidyText(this.lines.filter((line) => line !== null).join('\n')) : this.original;
  }
}

// ---- Addresses --------------------------------------------------------------------------------

const PUNCTUATION = '.,;:!?)]}>"\'';

/** An address without the punctuation a sentence puts after it. */
export function trimAddress(address: string): string {
  let end = address.trimEnd().length;
  while (end > 0 && PUNCTUATION.includes(address.charAt(end - 1))) end -= 1;
  return address.slice(0, end);
}

const NOT_IN_ADDRESS = /[ \t<>()[\],;:"\\]/;

/** Whether `token` is an email address and nothing else. */
export function isEmail(token: string): boolean {
  if (token.length > 254) return false;
  const at = token.indexOf('@');
  if (at <= 0 || at !== token.lastIndexOf('@') || NOT_IN_ADDRESS.test(token)) return false;
  const domain = token.slice(at + 1);
  const dot = domain.lastIndexOf('.');
  return dot > 0 && !domain.startsWith('.') && dot < domain.length - 2;
}

const AROUND = '<>()[]{},;:."\'';

/** The first email address among the words of a line. */
export function emailIn(line: string): string | undefined {
  for (let word of line.split(/\s+/)) {
    if (!word.includes('@') || word.length > 300) continue;
    let start = 0;
    let end = word.length;
    while (start < end && AROUND.includes(word.charAt(start))) start += 1;
    while (end > start && AROUND.includes(word.charAt(end - 1))) end -= 1;
    word = word.slice(start, end);
    if (word.toLowerCase().startsWith('mailto:')) word = word.slice(7);
    if (isEmail(word)) return word;
  }
  return undefined;
}

/** Whether `value` is an address a login can be filled on. */
export function isWebsite(value: string): boolean {
  if (value.length > 2048 || isEmail(value)) return false;
  const scheme = /^\s*([a-z][a-z0-9+.-]*):\/\//i.exec(value)?.[1]?.toLowerCase();
  if (scheme !== undefined && !['http', 'https', 'androidapp'].includes(scheme)) return false;
  return normaliseWebsite(value) !== null;
}

/** The http(s) addresses in a line, with where each is. */
export function urlsIn(line: string): Array<{ url: string; start: number; end: number }> {
  const out: Array<{ url: string; start: number; end: number }> = [];
  for (const match of line.matchAll(/https?:\/\/[^\s<>"]+/gi)) {
    const url = trimAddress(match[0]);
    if (isWebsite(url)) out.push({ url, start: match.index, end: match.index + url.length });
  }
  return out;
}

// ---- Cards and dates --------------------------------------------------------------------------

export const cardDigits = (text: string): string => text.replace(/[^0-9]/g, '');

/** Whether `value` is a card number: 12 to 19 digits, grouped or not, that pass the Luhn check. */
export function isCardNumber(value: string): boolean {
  if (value.length > 40 || !/^[0-9 -]*$/.test(value.trim())) return false;
  const digits = cardDigits(value);
  return digits.length >= 12 && digits.length <= 19 && !digits.startsWith('0') && luhn(digits);
}

interface CardFound {
  digits: string;
  start: number;
  end: number;
}

/** The lengths of card numbers, the commonest first: in `4111 1111 1111 1111 123` the first sixteen digits are the card. */
const CARD_LENGTHS = [16, 15, 19, 14, 13, 18, 17, 12];

/**
 * The first card number in a run of digit groups: one long group, or groups of three digits or more
 * after one of four, so that no telephone number, expiry or code beside it is taken into it.
 */
function cardInRun(run: string): CardFound | undefined {
  const groups = [...run.matchAll(/\d+/g)].slice(0, 12).map((match) => ({ digits: match[0], start: match.index }));
  for (const group of groups) {
    if (isCardNumber(group.digits)) return { digits: group.digits, start: group.start, end: group.start + group.digits.length };
  }
  for (const [i, first] of groups.entries()) {
    if (first.digits.length !== 4) continue;
    const found = new Map<number, CardFound>();
    let digits = '';
    for (const group of groups.slice(i)) {
      if (group.digits.length < 3 || digits.length >= 19) break;
      digits += group.digits;
      if (isCardNumber(digits)) found.set(digits.length, { digits, start: first.start, end: group.start + group.digits.length });
    }
    for (const length of CARD_LENGTHS) {
      const card = found.get(length);
      if (card) return card;
    }
  }
  return undefined;
}

/** The first card number in a line, with where it is. */
export function cardNumberIn(line: string): CardFound | undefined {
  const joins = (at: number) => at >= 0 && at < line.length && /[A-Za-z0-9+_]/.test(line.charAt(at));
  for (const match of line.matchAll(/\d+(?:[ -]\d+)*/g)) {
    const end = match.index + match[0].length;
    // A run too long to be a number with what follows it is no card.
    if (match[0].length > 64 || joins(match.index - 1) || joins(end)) continue;
    const card = cardInRun(match[0]);
    if (card) return { digits: card.digits, start: match.index + card.start, end: match.index + card.end };
  }
  return undefined;
}

export interface Expiry {
  month: number;
  year: number;
}

/** A year as people type it: 29 is 2029, 2029 stays. */
function yearOf(text: string): number | undefined {
  const year = Number(text);
  if (year <= 99) return 2000 + year;
  return year >= 1000 ? year : undefined;
}

/** The month and year of `MM/YY` or `MM/YYYY`. */
export function expiryOf(value: string): Expiry | undefined {
  const found = /^(0?[1-9]|1[0-2])\s?[/.-]\s?(\d{4}|\d{2})$/.exec(value.trim());
  const year = found ? yearOf(found[2] as string) : undefined;
  return found && year !== undefined ? { month: Number(found[1]), year } : undefined;
}

/**
 * Where the name that stands just before `start` begins in `folded`, a line as `fold` gives it, when
 * it is one of `names`; else `start`.
 */
function nameStart(folded: string, start: number, names: ReadonlySet<string>): number {
  const head = folded.slice(0, start).replace(/(?<![\s.:=])[\s.:=]+$/, '');
  let from = start;
  for (const name of names) {
    const at = head.length - name.length;
    if (at >= 0 && at < from && head.endsWith(name) && (at === 0 || !/[a-z0-9]/.test(head.charAt(at - 1)))) from = at;
  }
  return from;
}

/**
 * A `MM/YY` or `MM/YYYY` in a note: `key` says which name stands before it, so that `Exp 09/28` is taken
 * whole from `start` to `end`, and is undefined for a date alone.
 */
export interface CardDate extends Expiry {
  line: number;
  start: number;
  end: number;
  key: 'expires' | 'validFrom' | undefined;
}

/** The dates of a card in the lines of a text. */
export function cardDates(text: NoteText, names: LabelNames): CardDate[] {
  const out: CardDate[] = [];
  for (const [index, line] of text.entries()) {
    let folded: string | undefined;
    let seen = 0;
    for (const match of line.matchAll(/(?<![\d/.-])(0[1-9]|1[0-2])\s?\/\s?(\d{4}|\d{2})(?![\d/-])/g)) {
      if ((seen += 1) > 8) break;
      const year = yearOf(match[2] as string);
      if (year === undefined) continue;
      folded ??= fold(line);
      const expires = nameStart(folded, match.index, names.of('expires'));
      const validFrom = nameStart(folded, match.index, names.of('validFrom'));
      const key = validFrom < expires ? 'validFrom' : expires < match.index ? 'expires' : undefined;
      const start = Math.min(expires, validFrom);
      out.push({ line: index, month: Number(match[1]), year, start, end: match.index + match[0].length, key });
    }
  }
  return out;
}

/** Whether `value` is a `yyyy-mm-dd` date. */
export function isIsoDate(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value);
}

// ---- One-time secrets -------------------------------------------------------------------------

/** An address a code can be made of. A sentence after it is not part of its secret. */
function readOtpUri(address: string): OtpValue | undefined {
  if (/\s/.test(/[?&]secret=([^&#]*)/i.exec(address)?.[1] ?? '')) return undefined;
  const read = parseOtp(address);
  if (!read || (read.type !== 'steam' && read.digits !== 6 && read.digits !== 8)) return undefined;
  return read;
}

/** The first otpauth address in `text` that reads, with where it is. */
export function otpUriIn(text: string): { otp: OtpValue; start: number; end: number } | undefined {
  let tried = 0;
  for (const match of text.matchAll(/(?:otpauth|steam):\/\//gi)) {
    if (tried >= 10) break;
    tried += 1;
    let lineEnd = text.indexOf('\n', match.index);
    if (lineEnd < 0) lineEnd = text.length;
    const whole = text.slice(match.index, Math.min(lineEnd, match.index + 4096)).trimEnd();
    const space = whole.search(/\s/);
    // A space with more parameters after it is inside the address, as an issuer written with its
    // spaces; else the sentence goes on.
    const word = whole.slice(0, space);
    const candidates = space <= 0 ? [whole] : whole.indexOf('&', space) >= 0 ? [whole, word] : [word, whole];
    for (const candidate of candidates) {
      const address = trimAddress(candidate);
      const otp = readOtpUri(address);
      if (otp) return { otp, start: match.index, end: match.index + address.length };
    }
  }
  return undefined;
}

export const normaliseSecret = (value: string): string => value.replace(/[\s-]/g, '').toUpperCase();

/**
 * The base32 secret a text is, when it is nothing else: 16 characters or more in one word or in
 * groups of four (the last may be shorter). Without a label saying so it also has a digit or is all
 * in capitals, so that no word or sentence is taken for one.
 */
export function bareSecret(value: string, labelled = false): string | undefined {
  const text = value.trim();
  if (text.length > 200) return undefined;
  if (!/^[A-Za-z2-7]+=*$/.test(text) && !/^[A-Za-z2-7]{4}(?:[ -][A-Za-z2-7]{4}){3,}(?:[ -][A-Za-z2-7]{1,4})?$/.test(text)) {
    return undefined;
  }
  if (!labelled && !/[0-9]/.test(text) && text !== text.toUpperCase()) return undefined;
  const secret = normaliseSecret(text);
  return secret.length >= 16 && isValidSecret(secret) ? secret.replace(/=/g, '') : undefined;
}

// ---- Recovery codes ---------------------------------------------------------------------------

export interface Code {
  code: string;
  used: boolean;
  [key: string]: unknown;
}

/** Text split into codes as the apps split pasted ones (kemlock-core `parseCodes`), each once. */
export function parseCodes(text: string): string[] {
  const codes = new Set<string>();
  for (const line of text.split(/[\r\n]+/)) {
    for (const piece of line.split(/[,\t]+|\s{2,}/)) {
      const parts = piece.split(/\s+/).filter((part) => part !== '');
      if (parts.length === 2 && parts.every((part) => part.length <= 5)) codes.add(parts.join(' '));
      else for (const part of parts) codes.add(part);
    }
  }
  return [...codes];
}

const isPiece = (piece: string): boolean =>
  piece.length >= 4 && piece.length <= 64 && /^[A-Za-z0-9_-]+(?: [A-Za-z0-9_-]+)?$/.test(piece) && /[A-Za-z0-9]/.test(piece);

/** Each group of a piece written in two (`1234 5678`) has a digit of its own, so `May 2024` is no code. */
const hasDigit = (piece: string): boolean => piece.split(' ').every((part) => /[0-9]/.test(part));

const isDate = (text: string): boolean => /^(?:\d{4}-\d{2}-\d{2}|\d{2}-\d{2}-\d{4})$/.test(text);

/**
 * A card number as a card writes it: unbroken, or in groups of four set apart by single spaces or
 * dashes. Codes set apart by two spaces, a tab or a comma are never one.
 */
const CARD_FORM = /^(?:\d{12,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?)$/;

const shapeOf = (piece: string): string => piece.replace(/[0-9]/g, '9').replace(/[A-Za-z]/g, 'a');

export interface FoundCodes {
  codes: Code[];
  /** The lines they were on. */
  lines: number[];
}

function add(codes: Map<string, boolean>, pieces: readonly string[], used: boolean): void {
  for (const piece of pieces) codes.set(piece, used || (codes.get(piece) ?? false));
}

const codesOf = (codes: Map<string, boolean>): Code[] => [...codes].map(([code, used]) => ({ code, used }));

/**
 * The lines that are recovery codes for certain: each piece has a digit, or at least three pieces of
 * the text share one length and none is an ordinary word. Lines of an armoured block are none.
 */
export function sureCodes(text: NoteText, names: LabelNames): FoundCodes {
  const found: Array<{ index: number; pieces: string[]; used: boolean; digits: boolean; card: boolean }> = [];
  let armoured = false;
  for (const [index, line] of text.entries()) {
    if (line.includes('-----BEGIN ')) armoured = true;
    if (armoured) {
      if (line.includes('-----END ')) armoured = false;
      continue;
    }
    const stripped = stripListMarker(line);
    let bare = stripped.text;
    const said = labelledLine(bare);
    if (said && names.says(said.name, 'codes')) bare = said.value;
    if (bare === '' || isDate(bare)) continue;
    const pieces = parseCodes(bare);
    if (pieces.length === 0 || !pieces.every(isPiece)) continue;
    const digits = pieces.every(hasDigit);
    if (!digits && !pieces.every((piece) => hasDigit(piece) || (!piece.includes(' ') && !/^[A-Z]?[a-z]+$/.test(piece)))) continue;
    found.push({ index, pieces, used: stripped.used, digits, card: CARD_FORM.test(bare) && isCardNumber(bare) });
  }
  // A line that reads as a card number is codes only when other lines are codes of the shape of its pieces.
  const shapes = new Map<string, Set<string>>();
  for (const line of found) {
    if (line.card) continue;
    for (const piece of line.pieces) {
      const same = shapes.get(shapeOf(piece)) ?? new Set<string>();
      shapes.set(shapeOf(piece), same.add(piece));
    }
  }
  const lines = found.filter(
    (line) => !line.card || line.pieces.every((piece) => (shapes.get(shapeOf(piece))?.size ?? 0) >= Math.min(2, line.pieces.length)),
  );
  const lengths = new Map<number, Set<string>>();
  for (const line of lines) {
    for (const piece of line.pieces) {
      const same = lengths.get(piece.length) ?? new Set<string>();
      lengths.set(piece.length, same.add(piece));
    }
  }
  const codes = new Map<string, boolean>();
  const taken: number[] = [];
  for (const line of lines) {
    if (!line.digits && !line.pieces.every((piece) => (lengths.get(piece.length)?.size ?? 0) >= 3)) continue;
    add(codes, line.pieces, line.used);
    taken.push(line.index);
  }
  return { codes: codesOf(codes), lines: taken };
}

/** The longest line of a note taken as a code when none is one for certain. */
const MAX_CODE_LINE = 64;

/** Each line of a note as one code, as it is, for a note where no line is a code for certain. */
export function lineCodes(text: NoteText): FoundCodes {
  const codes = new Map<string, boolean>();
  const taken: number[] = [];
  for (const [index, line] of text.entries()) {
    const code = line.trim();
    if (code === '' || code.length > MAX_CODE_LINE) continue;
    add(codes, [code], false);
    taken.push(index);
  }
  return { codes: codesOf(codes), lines: taken };
}

/** Whether `piece` reads as a code by itself, not as a word of a longer one. */
const isCode = (piece: string): boolean =>
  isPiece(piece) && (hasDigit(piece) || (!piece.includes(' ') && !/^[A-Z]?[a-z]+$/.test(piece)));

/**
 * The codes of a custom field that keeps them, `[x] ` before a used one. A part between commas or line
 * breaks is split at its spaces only when every piece is a code; else it is one code as it is.
 */
export function fieldCodes(value: string): Code[] {
  const codes = new Map<string, boolean>();
  for (const part of value.split(/[\r\n,]+/)) {
    const { text, used } = stripListMarker(part);
    const pieces = parseCodes(text);
    add(codes, pieces.every(isCode) ? pieces : [text], used);
  }
  return codesOf(codes);
}

/** Codes one to a line, `[x] ` before a used one. */
export const codeLines = (codes: readonly Code[]): string[] => codes.map((entry) => `${entry.used ? '[x] ' : ''}${entry.code}`);

/** The furthest time, either side of 1970 in ms, that has a date. */
const LAST_TIME = 8_640_000_000_000_000;

/** When each used code was, one to a line: the code, then the time in UTC in the ISO 8601 form. */
export const usedOnLines = (codes: readonly Code[]): string[] =>
  codes.flatMap((entry) => {
    const at = entry['usedAt'];
    if (typeof at !== 'number' || !Number.isInteger(at)) return [];
    return `${entry.code} ${Math.abs(at) > LAST_TIME ? at : new Date(at).toISOString()}`;
  });

/** `codes` with the times `value` says (`usedOnLines`); undefined when a line of it says none or names no code of them. */
export function datedCodes(codes: readonly Code[], value: string): Code[] | undefined {
  const held = new Set(codes.map((entry) => entry.code));
  const times = new Map<string, number>();
  for (const line of value.split(LINE_BREAK)) {
    const said = line.trim();
    const space = said.lastIndexOf(' ');
    if (space < 0) return undefined;
    const code = said.slice(0, space);
    const time = said.slice(space + 1);
    const at = /^-?\d+$/.test(time) ? Number(time) : time.endsWith('Z') ? Date.parse(time) : Number.NaN;
    if (!Number.isFinite(at) || !held.has(code)) return undefined;
    times.set(code, at);
  }
  return codes.map((entry) => (times.has(entry.code) ? { ...entry, usedAt: times.get(entry.code) } : entry));
}

const CODES_WORDS = 'recovery codes?|backup codes?|codes? de recuperation|codes? de secours';

/** Whether a title says it is of recovery codes. */
export function saysRecoveryCodes(title: string): boolean {
  return new RegExp(`(?<![a-z0-9])(?:${CODES_WORDS})(?![a-z0-9])`).test(fold(title.normalize('NFC')));
}

const JOINING_WORDS = new Set(['for', 'of', 'de', 'du', 'pour']);
const JOINING_MARKS = '-–—:|·,/_';

/** The service a title names: without the words for recovery codes and what joined them, or the whole title when nothing is left. */
export function serviceOfTitle(title: string): string {
  // No title is longer than this, and the trimming below stays cheap.
  const text = title.slice(0, 300).normalize('NFC');
  const folded = fold(text);
  let out = '';
  let from = 0;
  for (const match of folded.matchAll(new RegExp(`(?<![a-z0-9])(?:${CODES_WORDS}|2fa)(?![a-z0-9])`, 'g'))) {
    out += `${text.slice(from, match.index)} `;
    from = match.index + match[0].length;
  }
  if (from === 0) return title;
  out += text.slice(from);
  const words = out.split(/\s+/).filter((word) => word !== '');
  const joins = (word: string) => /^[-–—:|·,./_()[\]+&]+$/.test(word) || JOINING_WORDS.has(word.toLowerCase());
  let start = 0;
  let end = words.length;
  while (start < end && joins(words[start] as string)) start += 1;
  while (end > start && joins(words[end - 1] as string)) end -= 1;
  let service = words.slice(start, end).join(' ');
  while (service !== '' && JOINING_MARKS.includes(service.charAt(0))) service = service.slice(1).trimStart();
  while (service !== '' && JOINING_MARKS.includes(service.charAt(service.length - 1))) service = service.slice(0, -1).trimEnd();
  if (service.length > 1 && service.startsWith('(') && service.endsWith(')')) service = service.slice(1, -1).trim();
  return service === '' ? title : service;
}
