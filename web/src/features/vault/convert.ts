// "Change type": the types an item can become, what is read out of its free text, and the body of
// the new item. The rules are shared with the apps (kemlock-core lib/features/convert), and both are
// held to one fixture (convert.fixture.json). Everything here is pure: nothing is written, kept or
// logged, and no value goes into an error.
//
// Reading is careful and bounded. Text past `MAX_READ` is not looked at (it stays in the note), every
// search walks the text forward once, and nothing is taken for a code, a password or a key on a
// guess: what is not recognised stays in the new item's note.
import { parseOtp, type OtpValue } from '@/import/otpLink';
import { opensshToPkcs8, readImportedSshKey } from '@/import/sshKey';
import { detectBrand, luhn } from './forms/cardBrand';
import { type SshMaterial, fromB64, pemBlocks, pgpHalves, pgpSecretProtected, readPastedSshKey, toB64 } from './forms/keyMaterial';
import { noteMembers, pinMembers, itemNote } from './members';
import { safeCodeOf, safeCodeUri } from './safeCode';
import type { ItemData } from './vault';
import { type WebsiteRule, readWebsites, writeWebsites } from './websites';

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

/** The types an item can be changed to, in the order they are offered. */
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

export type LabelKey =
  | 'username'
  | 'email'
  | 'password'
  | 'phone'
  | 'company'
  | 'website'
  | 'address'
  | 'title'
  | 'firstName'
  | 'middleName'
  | 'lastName'
  | 'fullName'
  | 'birthDate'
  | 'cardholder'
  | 'number'
  | 'brand'
  | 'expires'
  | 'validFrom'
  | 'cvv'
  | 'pin'
  | 'secret'
  | 'service'
  | 'code'
  | 'usedCode'
  | 'privateKey'
  | 'publicKey'
  | 'certificate'
  | 'passport'
  | 'driversLicence'
  | 'idCard'
  | 'taxNumber'
  | 'document';

/** The label a value without a place gets as a custom field or a note's line. */
export type ConvertLabel = (key: LabelKey) => string;

/** The parts of an item that are read. A `VaultItem` is one. */
export interface ConvertSource {
  kind: string;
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
 * Whether "Change type" is offered for what the item is: not for a passkey or a file, an item that
 * can't be read, a login that still holds passkeys, or a note that holds a security key's management
 * key, which no other type can keep.
 */
export function canConvert(source: ConvertSource): boolean {
  const kind = convertKindOf(source.kind);
  if (kind === null || kind === 'file' || kind === 'passkey' || source.data === null) return false;
  return !filled(source.data['passkeys']) && source.data['piv'] === undefined;
}

// ---- Small readers ----------------------------------------------------------------------------

/** How much of a text is looked at. The rest is left where it is. */
export const MAX_READ = 100_000;

function str(data: ItemData | null | undefined, key: string): string {
  const value = data?.[key];
  return typeof value === 'string' ? value : '';
}

function numberText(data: ItemData, key: string): string {
  const value = data[key];
  return typeof value === 'number' && Number.isFinite(value) ? String(value) : str(data, key);
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** A label as it is compared: no case, no accents, one kind of apostrophe, single spaces. */
function normal(text: string): string {
  return text
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/’/g, "'")
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

/** A list marker before a line: `1.`, `1)`, `-`, `*`, `•`, `[ ]`, `[x]` (used). */
export function stripMarker(line: string): { text: string; used: boolean } {
  let text = line.trim();
  let used = false;
  for (let i = 0; i < 3; i += 1) {
    const mark = /^(?:\d{1,3}[.)](?=\s)|[-*](?=\s)|•|\[[ xX]?\])/.exec(text)?.[0];
    if (mark === undefined) break;
    if (mark === '[x]' || mark === '[X]') used = true;
    text = text.slice(mark.length).trimStart();
  }
  return { text, used };
}

interface Labelled {
  label: string;
  value: string;
}

/** `label: value` or `label = value`; undefined for any other line. */
function labelled(line: string): Labelled | undefined {
  const text = stripMarker(line).text;
  const at = text.search(/[:=]/);
  if (at < 1 || at > 48) return undefined;
  return { label: normal(text.slice(0, at)), value: text.slice(at + 1).trim() };
}

/** The lines of a text, and which of them a form has taken. */
class Lines {
  readonly all: string[];
  private readonly taken = new Set<number>();
  private readonly labels: Array<Labelled | null> = [];

  constructor(text: string) {
    this.all = text.split(/\r\n|\r|\n/);
  }

  /** The lines that are looked at, with their place. */
  *readable(): Generator<[number, string]> {
    let read = 0;
    for (let i = 0; i < this.all.length; i += 1) {
      const line = this.all[i] as string;
      read += line.length + 1;
      if (read > MAX_READ) return;
      if (!this.taken.has(i)) yield [i, line];
    }
  }

  take(index: number): void {
    this.taken.add(index);
  }

  private labelAt(index: number, line: string): Labelled | null {
    let known = this.labels[index];
    if (known === undefined) {
      known = labelled(line) ?? null;
      this.labels[index] = known;
    }
    return known;
  }

  /** The value of the first line with one of `labels` that `read` accepts; that line is taken. */
  claim<T>(labels: readonly string[], read: (value: string) => T | undefined): T | undefined {
    for (const [index, line] of this.readable()) {
      const found = this.labelAt(index, line);
      if (!found || found.value === '' || !labels.includes(found.label)) continue;
      const value = read(found.value);
      if (value === undefined) continue;
      this.take(index);
      return value;
    }
    return undefined;
  }

  /** What is left, in order; the text as it was when nothing was taken. */
  rest(): string {
    if (this.taken.size === 0) return this.all.join('\n');
    return tidy(this.all.filter((_, index) => !this.taken.has(index)).join('\n'));
  }
}

/** Without blank lines at the ends, and never two in a row. */
function tidy(text: string): string {
  const out: string[] = [];
  for (const line of text.split('\n')) {
    const blank = line.trim() === '';
    if (blank && (out.length === 0 || out[out.length - 1] === '')) continue;
    out.push(blank ? '' : line);
  }
  while (out.length > 0 && out[out.length - 1] === '') out.pop();
  return out.join('\n');
}

const asText = (value: string): string => value;

const URL_IN_TEXT = /\bhttps?:\/\/[^\s<>"']+/gi;

/** An address without the punctuation a sentence puts after it. */
function trimUrl(url: string): string {
  let end = url.length;
  while (end > 0 && '.,;:!?)]}'.includes(url.charAt(end - 1))) end -= 1;
  return url.slice(0, end);
}

/** A website as it was typed: an http(s) address, or a bare host name. */
function website(value: string): string | undefined {
  if (/\s/.test(value) || value.length > 2000 || value.includes('@')) return undefined;
  if (/^https?:\/\/[^/]/i.test(value)) return trimUrl(value);
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(value) ? value : undefined;
}

function emailOf(value: string): string | undefined {
  return value.length <= 254 && /^[^\s@<>]+@[^\s@<>.]+(\.[^\s@<>.]+)+$/.test(value) ? value : undefined;
}

// ---- Recovery codes ---------------------------------------------------------------------------

/** A line's pieces, split as the apps split pasted codes (kemlock-core `parseCodes`). */
export function codePieces(line: string): string[] {
  const out: string[] = [];
  for (const column of line.split(/[,\t]+|\s{2,}/)) {
    const parts = column.split(/\s+/).filter((part) => part !== '');
    if (parts.length === 2 && parts.every((part) => part.length <= 5)) out.push(parts.join(' '));
    else out.push(...parts);
  }
  return out;
}

/** 4 to 64 letters, digits, `-` and `_`, with at most one space inside. */
const shaped = (piece: string): boolean =>
  piece.length >= 4 && piece.length <= 64 && /^[A-Za-z0-9_-]+(?: [A-Za-z0-9_-]+)?$/.test(piece);

const hasDigit = (piece: string): boolean => piece.split(' ').every((part) => /\d/.test(part));

interface Code {
  code: string;
  used: boolean;
  [key: string]: unknown;
}

interface CodeLine {
  index: number;
  used: boolean;
  pieces: string[];
}

/** The lines of a text that are codes for certain, by the rules above. */
function codeLines(lines: Lines): CodeLine[] {
  const candidates: CodeLine[] = [];
  const lengths = new Map<number, number>();
  for (const [index, line] of lines.readable()) {
    const { text, used } = stripMarker(line);
    if (text === '' || labelled(line) || text.search(URL_IN_TEXT) !== -1) continue;
    const pieces = codePieces(text);
    if (pieces.length === 0 || !pieces.every(shaped)) continue;
    // A card number in groups of four is not four codes.
    if (cardNumber(text) !== undefined) continue;
    // Two or more plain words are a sentence.
    if (text.split(/\s+/).filter((word) => /^[A-Za-z]+$/.test(word)).length > 1) continue;
    candidates.push({ index, used, pieces });
    for (const piece of pieces) lengths.set(piece.length, (lengths.get(piece.length) ?? 0) + 1);
  }
  return candidates.filter(
    ({ pieces }) =>
      pieces.every(hasDigit) ||
      // Codes of letters alone: at least three of one length, and none written like a word.
      pieces.every((piece) => (lengths.get(piece.length) ?? 0) >= 3 && !/^[A-Z][a-z]+$/.test(piece)),
  );
}

const SERVICE_WORDS = [
  /\b(?:recovery|backup)[ -]codes?\b/giu,
  /\bcodes? de (?:r[ée]cup[ée]ration|secours)(?![\p{L}])/giu,
  /\b2fa\b/giu,
];

/** The service a title of recovery codes names; the whole title when nothing else is in it. */
export function serviceOf(title: string): string {
  // No title is longer than this, and the trimming below stays cheap.
  let text = title.slice(0, 200).normalize('NFC').replace(/\s+/g, ' ');
  for (const words of SERVICE_WORDS) text = text.replace(words, ' ');
  text = text
    .replace(/\(\s*\)|\[\s*\]/g, ' ')
    .split(' ')
    .filter((word) => word !== '' && !/^[-–—:|·,/]+$/.test(word))
    .join(' ')
    .replace(/^[-–—:|·,/ ]+|[-–—:|·,/ ]+$/g, '');
  return text === '' ? title.trim() : text;
}

/** Whether a title says its item holds recovery codes. */
function namesCodes(title: string): boolean {
  return SERVICE_WORDS.slice(0, 2).some((words) => title.normalize('NFC').search(words) !== -1);
}

const SERVICE_LABELS = ['service'];
const WEBSITE_LABELS = ['website', 'url', 'site', 'web site', 'site web', 'web', 'adresse web'];

/** The most addresses read out of one text; the lines of any more stay in the note. */
const MAX_SITES = 20;

function claimWebsites(lines: Lines): string[] {
  const sites: string[] = [];
  while (sites.length < MAX_SITES) {
    const site = lines.claim(WEBSITE_LABELS, website);
    if (site === undefined) break;
    sites.push(site);
  }
  return sites;
}

/** The addresses in the text: a line that is one is taken, a sentence that holds one stays. */
function findUrls(lines: Lines): string[] {
  const sites: string[] = [];
  for (const [index, line] of lines.readable()) {
    for (const match of line.matchAll(URL_IN_TEXT)) {
      if (sites.length >= MAX_SITES) return sites;
      const url = trimUrl(match[0]);
      sites.push(url);
      if (stripMarker(line).text === match[0]) lines.take(index);
    }
  }
  return sites;
}

// ---- Keys -------------------------------------------------------------------------------------

type KeyFound =
  | { type: 'ssh'; material: SshMaterial }
  | { type: 'pgp'; private: string; public?: string | undefined }
  | { type: 'certificate'; material: SshMaterial; pem: string }
  /** A private key this vault can't read: its form is filled with the text, as if pasted. */
  | { type: 'unread'; form: 'ssh-key' | 'pgp-key' | 'certificate'; key: string; certificate?: string | undefined };

/** Where a key was: a part of the text (`source` 0) or of a custom field (1 and up). */
interface Span {
  source: number;
  start: number;
  end: number;
}

interface Block extends Span {
  label: string;
  text: string;
}

/** The most BEGIN markers looked at in one text. */
const MAX_BLOCKS = 50;

/** The PEM and armor blocks of a text, found by walking it forward. */
function blocksOf(text: string, source: number): Block[] {
  const out: Block[] = [];
  const unclosed = new Set<string>();
  let at = 0;
  for (let markers = 0; markers < MAX_BLOCKS; markers += 1) {
    const start = text.indexOf('-----BEGIN ', at);
    if (start === -1) return out;
    const label = /^[A-Z0-9 ]{1,40}(?=-----)/.exec(text.slice(start + 11, start + 56))?.[0];
    at = start + 11;
    if (label === undefined || unclosed.has(label)) continue;
    const close = `-----END ${label}-----`;
    const end = text.indexOf(close, at);
    if (end === -1) {
      unclosed.add(label);
      continue;
    }
    out.push({ label, source, start, end: end + close.length, text: text.slice(start, end + close.length) });
    at = end + close.length;
  }
  return out;
}

interface Run extends Span {
  body: string;
}

const B64_LINE = /^[A-Za-z0-9+/]+={0,2}$/;
const B64_IN_LINE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}/g;

/** The runs of base64 in a text, joined over line breaks, the longest first. */
function runsOf(text: string, source: number): Run[] {
  const out: Run[] = [];
  let run: Run | undefined;
  const close = () => {
    if (run && run.body.length >= 40) out.push(run);
    run = undefined;
  };
  let at = 0;
  for (const line of text.split('\n')) {
    const bare = line.trim();
    if (bare !== '' && B64_LINE.test(bare) && (run !== undefined || bare.length >= 16)) {
      run ??= { source, start: at, end: at, body: '' };
      run.body += bare;
      run.end = at + line.length;
      if (bare.endsWith('=')) close();
    } else {
      close();
      // A long run among other words, such as after a label.
      for (const match of line.matchAll(B64_IN_LINE)) {
        out.push({ source, start: at + match.index, end: at + match.index + match[0].length, body: match[0] });
      }
    }
    at += line.length + 1;
  }
  close();
  return out.sort((a, b) => b.body.length - a.body.length);
}

/** The armor of a binary key held as base64: a PKCS#8 key, or a transferable PGP key. */
export function armor(label: string, body: string): string {
  const lines = body.match(/.{1,64}/g) ?? [];
  const blank = label.startsWith('PGP ') ? '\n' : '';
  return `-----BEGIN ${label}-----\n${blank}${lines.join('\n')}\n-----END ${label}-----`;
}

const isCertificate = (label: string) =>
  label === 'CERTIFICATE' || label === 'TRUSTED CERTIFICATE' || label === 'X509 CERTIFICATE';
const isPrivate = (label: string) => label.endsWith('PRIVATE KEY') || label === 'PGP PRIVATE KEY BLOCK';

function certificatePemOf(block: Block): string | undefined {
  const body = pemBlocks(block.text)[0]?.body ?? '';
  if (body === '' || body.length % 4 !== 0 || !B64_LINE.test(body)) return undefined;
  return `${armor('CERTIFICATE', body)}\n`;
}

/** The key in a run of base64 with no markers: DER, or a PEM or OpenSSH text in base64. */
async function keyOfRun(body: string): Promise<KeyFound | undefined> {
  const material = await readPastedSshKey(body);
  if (material) return { type: 'ssh', material };
  let bytes: Uint8Array;
  try {
    bytes = fromB64(body);
  } catch {
    return undefined;
  }
  const head = new TextDecoder().decode(bytes.subarray(0, 64));
  if (head.startsWith('openssh-key-v1\0')) {
    const pkcs8 = await opensshToPkcs8(bytes).catch(() => undefined);
    const read = pkcs8 === undefined ? undefined : await readPastedSshKey(pkcs8);
    return read
      ? { type: 'ssh', material: read }
      : { type: 'unread', form: 'ssh-key', key: armor('OPENSSH PRIVATE KEY', toB64(bytes)) };
  }
  if (!head.trimStart().startsWith('-----BEGIN ')) return undefined;
  const found = await keyOfBlocks(blocksOf(new TextDecoder().decode(bytes), 0));
  return found?.key;
}

async function keyOfBlocks(blocks: Block[]): Promise<{ key: KeyFound; spans: Span[] } | undefined> {
  const certificate = blocks.find((block) => isCertificate(block.label) && certificatePemOf(block) !== undefined);
  const pem = certificate ? certificatePemOf(certificate) : undefined;
  const privates = blocks.filter((block) => isPrivate(block.label));
  for (const block of privates) {
    if (block.label === 'PGP PRIVATE KEY BLOCK') {
      const half = pgpHalves(block.text)?.private;
      if (half === undefined) continue;
      const open = blocks.find((other) => other.label === 'PGP PUBLIC KEY BLOCK');
      const pub = open ? pgpHalves(open.text)?.public : undefined;
      return {
        key: { type: 'pgp', private: half, ...(pub === undefined ? {} : { public: pub }) },
        spans: open && pub !== undefined ? [block, open] : [block],
      };
    }
    const material = await readImportedSshKey(block.text);
    if (!material) continue;
    return certificate && pem
      ? { key: { type: 'certificate', material, pem }, spans: [certificate, block] }
      : { key: { type: 'ssh', material }, spans: [block] };
  }
  const first = privates[0];
  if (!first) return undefined;
  // Locked with a passphrase, or of a kind this vault doesn't read: the form judges the text, and the
  // text stays in the note as well.
  const form = first.label === 'PGP PRIVATE KEY BLOCK' ? 'pgp-key' : pem ? 'certificate' : 'ssh-key';
  return {
    key: { type: 'unread', form, key: first.text, ...(form === 'certificate' ? { certificate: pem } : {}) },
    spans: [],
  };
}

/** The key in a note's text or, failing that, in one of its custom fields. */
async function findKey(texts: readonly string[]): Promise<{ key: KeyFound; spans: Span[] } | undefined> {
  const read = texts.map((text) => (text.length > MAX_READ ? text.slice(0, MAX_READ) : text));
  const blocks = read.flatMap((text, source) => blocksOf(text, source));
  const inBlocks = await keyOfBlocks(blocks);
  if (inBlocks && inBlocks.key.type !== 'unread') return inBlocks;
  for (const [source, text] of read.entries()) {
    for (const run of runsOf(text, source).slice(0, 3)) {
      // The body of a block is read as that block, not on its own.
      if (blocks.some((block) => block.source === source && run.start >= block.start && run.start < block.end)) continue;
      const key = await keyOfRun(run.body);
      if (key) return { key, spans: key.type === 'unread' ? [] : [run] };
    }
  }
  return inBlocks;
}

/** `text` without the parts from `spans`. */
function without(text: string, spans: readonly Span[]): string {
  if (spans.length === 0) return text;
  let out = text;
  for (const span of [...spans].sort((a, b) => b.start - a.start)) out = out.slice(0, span.start) + out.slice(span.end);
  return tidy(out);
}

// ---- MFA codes --------------------------------------------------------------------------------

const OTP_URI = /(?:otpauth|steam):\/\/[^\s<>"']+/i;
const SECRET_LABELS = [
  'secret',
  'totp',
  '2fa',
  'key',
  'cle',
  'totp secret',
  '2fa secret',
  'mfa secret',
  'otp secret',
  'secret key',
  'cle secrete',
];

/** A secret typed as authenticator apps print it: 16 or more Base32 characters. */
function base32Secret(value: string): OtpValue | undefined {
  const bare = value.replace(/[ -]/g, '');
  if (value.length > 256 || !/^[A-Za-z2-7]{16,}={0,6}$/.test(bare)) return undefined;
  return parseOtp(bare);
}

/**
 * A text that is nothing but a secret. Words are Base32 letters too, so it has to look like one: one
 * run or groups of four, all in one case, with a digit in it.
 */
function bareSecret(text: string): OtpValue | undefined {
  const value = text.trim();
  if (value.length > 256 || !/^(?:[A-Za-z2-7]+={0,6}|(?:[A-Za-z2-7]{4} )+[A-Za-z2-7]{1,4})$/.test(value)) return undefined;
  const oneCase = value === value.toUpperCase() || value === value.toLowerCase();
  return oneCase && /[2-7]/.test(value) ? base32Secret(value) : undefined;
}

/** The first `otpauth://` address of a text; its line is taken when nothing else is on it. */
function findOtpUri(lines: Lines): OtpValue | undefined {
  for (const [index, line] of lines.readable()) {
    const uri = OTP_URI.exec(line)?.[0];
    const value = uri === undefined ? undefined : parseOtp(uri);
    if (uri === undefined || !value) continue;
    const text = stripMarker(line).text;
    if (text === uri || labelled(line)?.value === uri) lines.take(index);
    return value;
  }
  return undefined;
}

function otpUriOf(value: unknown): OtpValue | undefined {
  if (typeof value !== 'string' || value.length > 4000) return undefined;
  const text = value.trim();
  return /^(?:otpauth|steam):\/\//i.test(text) ? parseOtp(text) : undefined;
}

/** The address that sets up `otp` in an authenticator, which reads back as the same code. */
export function otpAddress(otp: OtpValue): string {
  const issuer = encodeURIComponent(otp.issuer);
  const label = encodeURIComponent(otp.label);
  const query = [
    `secret=${otp.secret}`,
    ...(otp.issuer === '' ? [] : [`issuer=${issuer}`]),
    `algorithm=${otp.algorithm}`,
    `digits=${otp.digits}`,
    `period=${otp.period}`,
    ...(otp.type === 'hotp' ? [`counter=${otp.counter ?? 0}`] : []),
  ].join('&');
  return `otpauth://${otp.type}/${otp.issuer === '' ? '' : `${issuer}:`}${label}?${query}`;
}

// ---- Logins, cards, people --------------------------------------------------------------------

const USERNAME_LABELS = ['username', 'user name', 'user', 'user id', 'login', 'identifiant', 'utilisateur', "nom d'utilisateur"];
const EMAIL_LABELS = ['email', 'e-mail', 'mail', 'email address', 'e-mail address', 'courriel', 'adresse e-mail', 'adresse email', 'adresse mail'];
const PASSWORD_LABELS = ['password', 'pass', 'passwd', 'pwd', 'mot de passe', 'mdp'];

interface LoginRead {
  username?: string | undefined;
  email?: string | undefined;
  password?: string | undefined;
  sites: string[];
}

/** Whether the item holds a value already: its line is then left in the note. */
type Held = (name: Slot) => boolean;

const nothing: Held = () => false;

/** Labelled user name, email, password and website lines. Without a label, nothing is a password. */
function readLogin(lines: Lines, held: Held): LoginRead {
  const username = held('username') ? undefined : lines.claim(USERNAME_LABELS, asText);
  let email = held('email') ? undefined : lines.claim(EMAIL_LABELS, emailOf);
  const password = held('password') ? undefined : lines.claim(PASSWORD_LABELS, asText);
  const sites = [...claimWebsites(lines), ...findUrls(lines)];
  if (username === undefined && email === undefined && !held('username') && !held('email')) email = loneEmail(lines);
  return { username, email, password, sites };
}

function loneEmail(lines: Lines): string | undefined {
  for (const [index, line] of lines.readable()) {
    const email = emailOf(stripMarker(line).text);
    if (email === undefined) continue;
    lines.take(index);
    return email;
  }
  return undefined;
}

const NUMBER_LABELS = ['number', 'card number', 'card', 'numero', 'numero de carte', 'carte', 'no de carte', 'n° de carte'];
const HOLDER_LABELS = ['cardholder', 'card holder', 'holder', 'name on card', 'titulaire', 'titulaire de la carte', 'porteur'];
const EXPIRY_LABELS = ['expiry', 'expires', 'expiration', 'exp', 'expiry date', 'expiration date', 'valid thru', 'valid until', "date d'expiration", 'expire le', 'validite'];
const CVV_LABELS = ['cvv', 'cvc', 'cvv2', 'csc', 'security code', 'cryptogramme', 'cryptogramme visuel', 'code de securite'];
const PIN_LABELS = ['pin', 'pin code', 'code pin', 'code confidentiel'];

/** 12 to 19 digits, in groups or not, that are not part of a longer run or of a phone number. */
const CARD_IN_TEXT = /(?<![A-Za-z0-9+]|\d[ -])\d(?:[ -]?\d){11,18}(?![ -]?\d|[A-Za-z])/g;
const EXPIRY_IN_TEXT = /(?<![\d/])(0[1-9]|1[0-2]) ?\/ ?(\d{4}|\d{2})(?![\d/])/;

function cardNumber(value: string): string | undefined {
  const digits = value.replace(/[ -]/g, '');
  return /^\d{12,19}$/.test(digits) && luhn(digits) ? digits : undefined;
}

interface Expiry {
  month: number;
  year: number;
}

function expiryOf(value: string): Expiry | undefined {
  const found = /^(0?[1-9]|1[0-2]) ?[/.-] ?(\d{4}|\d{2})$/.exec(value.trim());
  if (!found) return undefined;
  const year = Number(found[2]);
  return { month: Number(found[1]), year: year < 100 ? 2000 + year : year };
}

interface CardRead {
  number?: string | undefined;
  expiry?: Expiry | undefined;
  holder?: string | undefined;
  cvv?: string | undefined;
  pin?: string | undefined;
}

function readCard(lines: Lines, held: Held): CardRead {
  const holder = held('cardholder') ? undefined : lines.claim(HOLDER_LABELS, asText);
  const cvv = lines.claim(CVV_LABELS, (value) => (/^\d{3,4}$/.test(value) ? value : undefined));
  const pin = lines.claim(PIN_LABELS, (value) => (/^\d{3,12}$/.test(value) ? value : undefined));
  let number = lines.claim(NUMBER_LABELS, cardNumber);
  if (number === undefined) {
    search: for (const [index, line] of lines.readable()) {
      for (const match of line.matchAll(CARD_IN_TEXT)) {
        number = cardNumber(match[0]);
        if (number === undefined) continue;
        if (stripMarker(line).text === match[0]) lines.take(index);
        break search;
      }
    }
  }
  let expiry = lines.claim(EXPIRY_LABELS, expiryOf);
  // A month and a year on their own mean a card only beside a card number.
  if (expiry === undefined && number !== undefined) {
    for (const [index, line] of lines.readable()) {
      const found = EXPIRY_IN_TEXT.exec(line);
      if (!found) continue;
      expiry = expiryOf(found[0]);
      const around = normal(line.replace(found[0], ''));
      if (around === '' || EXPIRY_LABELS.includes(around)) lines.take(index);
      break;
    }
  }
  return { number, expiry, holder, cvv, pin };
}

const PERSON_LABELS = {
  fullName: ['name', 'full name', 'nom complet'],
  givenName: ['first name', 'given name', 'prenom'],
  middleName: ['middle name', 'deuxieme prenom'],
  familyName: ['last name', 'family name', 'surname', 'nom de famille'],
  company: ['company', 'organisation', 'organization', 'societe', 'entreprise'],
  phone: ['phone', 'phone number', 'tel', 'telephone', 'mobile', 'portable', 'numero de telephone'],
  line: ['address', 'adresse', 'street', 'rue'],
  city: ['city', 'town', 'ville'],
  region: ['region', 'state', 'province'],
  postalCode: ['postal code', 'postcode', 'zip', 'zip code', 'code postal'],
  country: ['country', 'pays'],
  birthDate: ['birth date', 'birthday', 'date of birth', 'date de naissance'],
} as const;

type PersonKey = keyof typeof PERSON_LABELS;
type PersonRead = Partial<Record<PersonKey | 'email', string>>;

function readPerson(lines: Lines, held: Held, addressHeld = false): PersonRead {
  const out: PersonRead = {};
  const has = (key: PersonKey): boolean =>
    key === 'fullName'
      ? held('cardholder')
      : (key === 'givenName' || key === 'familyName' || key === 'middleName' || key === 'company' || key === 'phone' || key === 'birthDate') &&
        held(key);
  // In French `nom` is the family name beside a `prénom`, and the whole name alone.
  const given = has('givenName') ? undefined : lines.claim(PERSON_LABELS.givenName, asText);
  if (given !== undefined) out.givenName = given;
  const nomIs: PersonKey = given === undefined ? 'fullName' : 'familyName';
  const nom = has(nomIs) ? undefined : lines.claim(['nom'], asText);
  if (nom !== undefined) out[nomIs] = nom;
  for (const key of Object.keys(PERSON_LABELS) as PersonKey[]) {
    if (out[key] !== undefined || has(key)) continue;
    if (addressHeld && (key === 'line' || key === 'city' || key === 'region' || key === 'postalCode' || key === 'country')) continue;
    const value = lines.claim(PERSON_LABELS[key], (text) =>
      key !== 'birthDate' || /^\d{4}-\d{2}-\d{2}$/.test(text) ? text : undefined,
    );
    if (value !== undefined) out[key] = value;
  }
  const email = held('email') ? undefined : (lines.claim(EMAIL_LABELS, emailOf) ?? loneEmail(lines));
  if (email !== undefined) out.email = email;
  return out;
}

// ---- What an item holds -----------------------------------------------------------------------

type Slot =
  | 'username'
  | 'email'
  | 'password'
  | 'phone'
  | 'company'
  | 'cardholder'
  | 'title'
  | 'givenName'
  | 'middleName'
  | 'familyName'
  | 'birthDate'
  | 'number'
  | 'brand'
  | 'cvv'
  | 'pin';

interface Extra {
  /** A label of ours, or the member's own name. */
  label: LabelKey | { name: string };
  value: string;
  secret: boolean;
}

interface Parts {
  name: string;
  /** The item's own note; a note's text. What is read out of it leaves it. */
  note: string;
  sites: WebsiteRule[];
  slots: Map<Slot, string>;
  address: Record<string, unknown> | undefined;
  expMonth: number | undefined;
  expYear: number | undefined;
  codes: Code[];
  service: string;
  otp: OtpValue | undefined;
  /** A key item's own halves, kept as they are. */
  key: ItemData | undefined;
  documents: unknown[];
  /** The item's custom fields, as it holds them. */
  fields: unknown[];
  extras: Extra[];
}

/** Members that say something about the item and not its content, or that are handled on their own. */
const ABOUT = new Set([
  'id',
  'name',
  'updatedAt',
  'addedAt',
  'createdAt',
  'trashedAt',
  'links',
  'linkedLoginId',
  'accountId',
  'history',
  'previousPasswords',
  'passwordHistory',
  'passwordChangedAt',
  'passkeys',
  'healthIgnore',
  'codeWarning',
  'breachesDismissed',
  'noBackupCodes',
  'order',
  'spaceId',
  'folder',
  'source',
  'tags',
  'pinned',
  'favorite',
  'fields',
  'note',
  'notes',
  'attachments',
  'uris',
  'urls',
  'websites',
]);

const OWN: Record<string, readonly string[]> = {
  login: ['username', 'password'],
  note: ['title', 'text'],
  code: ['type', 'issuer', 'label', 'secret', 'algorithm', 'digits', 'period', 'counter'],
  backupCodes: ['serviceName', 'codes'],
  card: ['cardholder', 'number', 'brand', 'expMonth', 'expYear', 'code', 'pin', 'validFromMonth', 'validFromYear'],
  identity: ['title', 'givenName', 'middleName', 'familyName', 'company', 'email', 'phone', 'username', 'birthDate', 'address', 'documents'],
  contact: ['company', 'email', 'phone', 'address', 'public', 'sourceEmail', 'checkedAt', 'checkedFingerprint', 'checkedAddresses'],
  key: ['kind', 'algorithm', 'bits', 'private', 'public', 'certificate', 'origin', 'protected', 'fingerprint', 'expiresOn', 'card'],
  safeCode: ['secret', 'period', 'wordlist', 'rotatedAt'],
};

const IDENTITY_SLOTS = ['title', 'givenName', 'middleName', 'familyName', 'company', 'email', 'phone', 'username', 'birthDate'] as const;

function codesOf(data: ItemData): Code[] {
  const list = data['codes'];
  if (!Array.isArray(list)) return [];
  return list.filter((entry): entry is Code => isObject(entry) && typeof entry['code'] === 'string');
}

function otpOfData(data: ItemData): OtpValue | undefined {
  const secret = str(data, 'secret');
  if (secret === '') return undefined;
  const type = data['type'] === 'hotp' || data['type'] === 'steam' ? data['type'] : 'totp';
  const algorithm = data['algorithm'] === 'SHA256' || data['algorithm'] === 'SHA512' ? data['algorithm'] : 'SHA1';
  const num = (key: string, fallback: number) => {
    const value = data[key];
    return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : fallback;
  };
  return {
    secret,
    type,
    algorithm,
    digits: num('digits', type === 'steam' ? 5 : 6),
    period: num('period', 30),
    ...(type === 'hotp' ? { counter: num('counter', 0) } : {}),
    issuer: str(data, 'issuer'),
    label: str(data, 'label'),
  };
}

function nameOf(kind: ConvertKind, data: ItemData): string {
  return (kind === 'note' ? str(data, 'title') : '') || str(data, 'name') || str(data, 'serviceName') || str(data, 'issuer') || str(data, 'label');
}

function partsOf(source: ConvertSource, kind: ConvertKind): Parts {
  const data = source.data as ItemData;
  const parts: Parts = {
    name: nameOf(kind, data),
    note: kind === 'note' ? str(data, 'text') : itemNote(source.kind, data),
    sites: readWebsites(data).filter((rule) => rule.uri !== ''),
    slots: new Map(),
    address: undefined,
    expMonth: undefined,
    expYear: undefined,
    codes: [],
    service: '',
    otp: undefined,
    key: undefined,
    documents: [],
    fields: Array.isArray(data['fields']) ? [...data['fields']] : [],
    extras: [],
  };
  const slot = (name: Slot, value: string) => {
    if (value !== '') parts.slots.set(name, value);
  };
  const extra = (label: Extra['label'], value: string, secret = false) => {
    if (value !== '') parts.extras.push({ label, value, secret });
  };
  switch (kind) {
    case 'login':
      slot('username', str(data, 'username'));
      slot('password', str(data, 'password'));
      break;
    case 'code':
      parts.otp = otpOfData(data);
      break;
    case 'backupCodes':
      parts.codes = codesOf(data);
      parts.service = str(data, 'serviceName');
      break;
    case 'card': {
      slot('cardholder', str(data, 'cardholder'));
      slot('number', str(data, 'number'));
      slot('brand', str(data, 'brand'));
      slot('cvv', str(data, 'code'));
      slot('pin', str(data, 'pin'));
      if (typeof data['expMonth'] === 'number') parts.expMonth = data['expMonth'];
      if (typeof data['expYear'] === 'number') parts.expYear = data['expYear'];
      const from = [numberText(data, 'validFromMonth'), numberText(data, 'validFromYear')].filter((part) => part !== '');
      extra('validFrom', from.join('/'));
      break;
    }
    case 'identity': {
      for (const key of IDENTITY_SLOTS) slot(key, str(data, key));
      if (isObject(data['address'])) parts.address = data['address'];
      if (Array.isArray(data['documents'])) parts.documents = data['documents'];
      break;
    }
    case 'contact': {
      slot('company', str(data, 'company'));
      slot('email', str(data, 'email'));
      slot('phone', str(data, 'phone'));
      slot('cardholder', str(data, 'name'));
      const address = str(data, 'address');
      if (address !== '') parts.address = { lines: address.split(/\r?\n/).filter((line) => line.trim() !== '') };
      const key = str(data, 'public');
      if (key !== '') extra('publicKey', armor('PGP PUBLIC KEY BLOCK', key));
      break;
    }
    case 'key':
      parts.key = data;
      break;
    case 'safeCode': {
      const code = safeCodeOf(data);
      extra('secret', safeCodeUri(code) ?? code.secret, true);
      break;
    }
  }
  const own = OWN[kind] ?? [];
  for (const [key, value] of Object.entries(data)) {
    if (ABOUT.has(key) || own.includes(key)) continue;
    const address = otpUriOf(value);
    if (address) parts.otp ??= address;
    // What another app wrote is not dropped: it becomes a field under its own name.
    else if (typeof value === 'string' || typeof value === 'number') extra({ name: key }, String(value));
  }
  return parts;
}

// ---- Reading a note into the parts ------------------------------------------------------------

/** A custom field's value, when it is a text or a hidden one. */
function fieldText(entry: unknown): string {
  if (!isObject(entry) || typeof entry['value'] !== 'string') return '';
  return entry['value'];
}

function fill(parts: Parts, name: Slot, value: string | undefined): void {
  if (value !== undefined && value !== '') parts.slots.set(name, value);
}

function addSites(parts: Parts, sites: readonly string[]): void {
  for (const uri of sites) {
    if (!parts.sites.some((rule) => rule.uri === uri)) parts.sites.push({ uri, match: 'default' });
  }
}

/** Reads the codes of a note into `parts`; true when no line was one for certain. */
function takeCodes(parts: Parts): boolean {
  const lines = new Lines(parts.note);
  const service = lines.claim(SERVICE_LABELS, asText);
  addSites(parts, claimWebsites(lines));
  let found: CodeLine[] = codeLines(lines);
  const unsure = found.length === 0;
  if (unsure) {
    // Every line, as the apps take pasted text.
    found = [];
    for (const [index, line] of lines.readable()) {
      const { text, used } = stripMarker(line);
      if (text !== '') found.push({ index, used, pieces: codePieces(text) });
    }
  }
  const codes = new Map(parts.codes.map((entry) => [entry.code, entry]));
  for (const { index, used, pieces } of found) {
    lines.take(index);
    for (const code of pieces) if (!codes.has(code)) codes.set(code, { code, used });
  }
  parts.codes = [...codes.values()];
  parts.service = service ?? (parts.service || serviceOf(parts.name));
  parts.note = lines.rest();
  return unsure && parts.codes.length > 0;
}

function takeOtp(parts: Parts): void {
  if (parts.otp) return;
  const lines = new Lines(parts.note);
  let otp = findOtpUri(lines);
  if (!otp) {
    const at = parts.fields.findIndex((entry) => otpUriOf(fieldText(entry)) !== undefined);
    if (at !== -1) {
      otp = otpUriOf(fieldText(parts.fields[at]));
      parts.fields.splice(at, 1);
    }
  }
  otp ??= lines.claim(SECRET_LABELS, base32Secret);
  if (!otp) {
    otp = bareSecret(parts.note);
    if (otp) {
      parts.note = '';
      parts.otp = otp;
      return;
    }
  }
  if (!otp) return;
  addSites(parts, claimWebsites(lines));
  parts.otp = otp;
  parts.note = lines.rest();
}

async function takeKey(parts: Parts): Promise<KeyFound | undefined> {
  const texts = [parts.note, ...parts.fields.map(fieldText)];
  const found = await findKey(texts);
  if (!found) return undefined;
  // A field that held nothing but a part of the key has nothing left to say.
  const emptied = new Set<number>();
  for (let source = 1; source < texts.length; source += 1) {
    const spans = found.spans.filter((span) => span.source === source);
    if (spans.length > 0 && without(texts[source] as string, spans) === '') emptied.add(source - 1);
  }
  parts.fields = parts.fields.filter((_, index) => !emptied.has(index));
  parts.note = without(
    parts.note,
    found.spans.filter((span) => span.source === 0),
  );
  return found.key;
}

/** Fills what `to` holds from the note, leaving in the note what it didn't take. */
function readNote(parts: Parts, to: TargetKind): void {
  const held: Held = (name) => parts.slots.has(name);
  const lines = new Lines(parts.note);
  if (to === 'login') {
    const read = readLogin(lines, held);
    for (const name of ['username', 'email', 'password'] as const) fill(parts, name, read[name]);
    addSites(parts, read.sites);
  } else if (to === 'card') {
    const read = readCard(lines, held);
    fill(parts, 'number', read.number);
    fill(parts, 'cardholder', read.holder);
    fill(parts, 'cvv', read.cvv);
    fill(parts, 'pin', read.pin);
    parts.expMonth ??= read.expiry?.month;
    parts.expYear ??= read.expiry?.year;
  } else if (to === 'identity' || to === 'contact') {
    // An address the item has already stays, and so do the note's address lines.
    const read = readPerson(lines, held, parts.address !== undefined);
    for (const key of ['givenName', 'middleName', 'familyName', 'company', 'phone', 'email', 'birthDate'] as const) {
      fill(parts, key, read[key]);
    }
    fill(parts, 'cardholder', read.fullName);
    const address: Record<string, unknown> = {};
    if (read.line !== undefined) address['lines'] = [read.line];
    for (const key of ['city', 'region', 'postalCode', 'country'] as const) {
      if (read[key] !== undefined) address[key] = read[key];
    }
    if (Object.keys(address).length > 0) parts.address = address;
  } else {
    return;
  }
  parts.note = lines.rest();
}

// ---- The types on offer -----------------------------------------------------------------------

/** What the note of an item is recognised as. */
async function recognised(source: ConvertSource, kind: ConvertKind): Promise<Set<TargetKind>> {
  const found = new Set<TargetKind>();
  const parts = partsOf(source, kind);
  if (kind !== 'code') {
    const otp = { ...parts, fields: [...parts.fields] };
    takeOtp(otp);
    if (otp.otp) found.add('code');
  }
  if (kind !== 'key' && (await takeKey({ ...parts, fields: [...parts.fields] }))) found.add('key');
  const codes = codeLines(new Lines(parts.note));
  const count = codes.reduce((sum, line) => sum + line.pieces.length, 0);
  if (count >= 2 || (count === 1 && namesCodes(parts.name))) found.add('backupCodes');
  const login = readLogin(new Lines(parts.note), nothing);
  if (login.password !== undefined && (login.username ?? login.email ?? login.sites[0]) !== undefined) found.add('login');
  if (readCard(new Lines(parts.note), nothing).number !== undefined) found.add('card');
  const person = readPerson(new Lines(parts.note), nothing);
  const said = Object.keys(person).filter((key) => key !== 'email').length;
  if (said >= 2 || (said === 1 && person.email !== undefined)) {
    found.add(person.birthDate !== undefined || person.line !== undefined ? 'identity' : 'contact');
  }
  return found;
}

/** The types `source` can become: the ones recognised in it first, then the rest in their usual order. */
export async function convertTargets(source: ConvertSource): Promise<ConvertTarget[]> {
  const kind = convertKindOf(source.kind);
  if (kind === null || !canConvert(source)) return [];
  if (kind === 'safeCode') return [{ kind: 'note', suggested: false }];
  const found = await recognised(source, kind);
  const offered = CONVERT_TYPES.filter((to) => to !== kind && ((to !== 'code' && to !== 'key') || found.has(to)));
  return [
    ...offered.filter((to) => found.has(to)).map((to) => ({ kind: to, suggested: true })),
    ...offered.filter((to) => !found.has(to)).map((to) => ({ kind: to, suggested: false })),
  ];
}

// ---- The new item -----------------------------------------------------------------------------

/** Writes the custom fields and note lines of what the new type has no place for. */
class Rest {
  readonly fields: Array<{ name: string; value: string; kind: 'text' | 'hidden' }> = [];
  readonly more: string[] = [];

  constructor(private readonly label: ConvertLabel) {}

  private nameOf(label: Extra['label']): string {
    return typeof label === 'string' ? this.label(label) : label.name;
  }

  /** A secret becomes a hidden field; longer free text goes to the note; the rest is a text field. */
  put(label: Extra['label'], value: string | undefined, secret = false): void {
    if (value === undefined || value === '') return;
    if (!secret && value.includes('\n')) this.more.push(`${this.nameOf(label)}:\n${value}`);
    else this.fields.push({ name: this.nameOf(label), value, kind: secret ? 'hidden' : 'text' });
  }
}

function oneLine(value: string): string {
  return value
    .split(/\r?\n/)
    .map((part) => part.trim())
    .filter((part) => part !== '')
    .join(', ');
}

function addressText(address: Record<string, unknown> | undefined): string {
  if (!address) return '';
  const lines = Array.isArray(address['lines']) ? address['lines'] : [];
  return [...lines, address['city'], address['region'], address['postalCode'], address['country']]
    .filter((part): part is string => typeof part === 'string' && part.trim() !== '')
    .join(', ');
}

function expiryText(parts: Parts): string {
  const month = parts.expMonth === undefined ? '' : String(parts.expMonth).padStart(2, '0');
  return [month, parts.expYear === undefined ? '' : String(parts.expYear)].filter((part) => part !== '').join('/');
}

const DOCUMENT_LABELS = new Set<string>(['passport', 'driversLicence', 'idCard', 'taxNumber']);

function putDocuments(rest: Rest, documents: readonly unknown[]): void {
  for (const document of documents) {
    if (!isObject(document)) continue;
    const type = str(document, 'type');
    const label = DOCUMENT_LABELS.has(type) ? (type as LabelKey) : 'document';
    rest.put(label, str(document, 'number'), true);
    for (const [key, value] of Object.entries(document)) {
      if (key !== 'id' && key !== 'type' && key !== 'number' && typeof value === 'string') rest.put({ name: key }, value);
    }
  }
}

function fullName(parts: Parts): string {
  const names = (['givenName', 'middleName', 'familyName'] as const).map((key) => parts.slots.get(key) ?? '');
  return names.filter((part) => part !== '').join(' ');
}

/** A key item's armoured halves: the private key, and its certificate when it has one. */
function keyTexts(key: ItemData): { private: string; public: string; certificate: string } {
  const pgp = str(key, 'kind') === 'pgp' || str(key, 'algorithm') === 'pgp';
  const own = str(key, 'private');
  const open = str(key, 'public');
  return {
    private: own === '' ? '' : armor(pgp ? 'PGP PRIVATE KEY BLOCK' : 'PRIVATE KEY', own),
    public: open === '' ? '' : armor(pgp ? 'PGP PUBLIC KEY BLOCK' : 'PUBLIC KEY', open),
    certificate: str(key, 'certificate').trim(),
  };
}

function build(parts: Parts, to: TargetKind, found: KeyFound | undefined, label: ConvertLabel): {
  kind: string;
  data: ItemData;
  paste?: KeyPaste | undefined;
} {
  const rest = new Rest(label);
  const slots = new Map(parts.slots);
  const take = (name: Slot): string | undefined => {
    const value = slots.get(name);
    slots.delete(name);
    return value;
  };
  let name = parts.name;
  let kind: string = to;
  let data: ItemData = {};
  let paste: KeyPaste | undefined;
  /** The text of a new note, before the item's own note. */
  const main: string[] = [];
  const lines: string[] = [];
  let holdsSites = false;
  let holdsDocuments = false;
  let holdsExpiry = false;
  let holdsCodes = false;
  let holdsOtp = false;
  let holdsService = false;
  let holdsAddress = false;
  let holdsKey = false;
  const line = (key: LabelKey, value: string | undefined) => {
    if (value !== undefined && value !== '') lines.push(`${label(key)}: ${oneLine(value)}`);
  };

  switch (to) {
    case 'login': {
      const username = take('username') ?? take('email');
      if (slots.get('email') === username) slots.delete('email');
      data = { username: username ?? '', password: take('password') ?? '' };
      holdsSites = true;
      break;
    }
    case 'code': {
      const otp = parts.otp;
      if (!otp) throw new ConvertError('nothingFound');
      const account = take('username') ?? take('email');
      data = {
        type: otp.type,
        issuer: otp.issuer || name,
        label: otp.label || account || '',
        secret: otp.secret,
        algorithm: otp.algorithm,
        digits: otp.digits,
        period: otp.period,
        ...(otp.counter === undefined ? {} : { counter: otp.counter }),
      };
      if (otp.label !== '' && account !== undefined && account !== otp.label) rest.put('username', account);
      holdsSites = true;
      holdsOtp = true;
      break;
    }
    case 'backupCodes':
      data = { serviceName: parts.service || serviceOf(name), codes: parts.codes };
      holdsSites = true;
      holdsCodes = true;
      holdsService = true;
      break;
    case 'card': {
      const number = take('number');
      const brand = take('brand');
      data = {
        cardholder: take('cardholder') ?? (fullName(parts) || undefined),
        number,
        brand: detectBrand(number ?? '')?.name ?? brand,
        expMonth: parts.expMonth,
        expYear: parts.expYear,
        code: take('cvv'),
        pin: take('pin'),
      };
      // The holder is the person's name: it is not said twice.
      if (parts.slots.get('cardholder') === undefined) for (const key of ['givenName', 'familyName', 'middleName'] as const) slots.delete(key);
      holdsExpiry = true;
      break;
    }
    case 'identity': {
      const person: ItemData = {};
      for (const key of ['title', 'givenName', 'middleName', 'familyName', 'company', 'phone', 'birthDate'] as const) {
        person[key] = take(key);
      }
      const username = slots.get('username');
      person['email'] = take('email') ?? (username && emailOf(username) ? take('username') : undefined);
      const holder = take('cardholder');
      if (holder !== undefined && person['givenName'] === undefined && person['familyName'] === undefined) {
        const words = holder.split(/\s+/).filter((word) => word !== '');
        if (words.length > 1) {
          person['familyName'] = words.pop();
          person['givenName'] = words.shift();
          if (words.length > 0) person['middleName'] = words.join(' ');
        } else {
          person['givenName'] = words[0];
        }
        name ||= holder;
      }
      data = { ...person, address: parts.address, ...(parts.documents.length > 0 ? { documents: parts.documents } : {}) };
      holdsAddress = true;
      holdsDocuments = true;
      break;
    }
    case 'contact': {
      const username = slots.get('username');
      const holder = take('cardholder');
      const full = fullName(parts) || holder || '';
      for (const key of ['givenName', 'middleName', 'familyName'] as const) slots.delete(key);
      name ||= full;
      if (full !== name) rest.put('fullName', full);
      const address = addressText(parts.address);
      data = {
        company: take('company'),
        email: take('email') ?? (username && emailOf(username) ? take('username') : undefined),
        phone: take('phone'),
        address: address === '' ? undefined : address,
        source: 'manual',
      };
      holdsAddress = true;
      break;
    }
    case 'note': {
      holdsSites = true;
      holdsCodes = true;
      holdsKey = true;
      holdsAddress = true;
      holdsExpiry = true;
      holdsService = true;
      if (parts.codes.length > 0) main.push(parts.codes.map((entry) => `${entry.used === true ? '[x] ' : ''}${entry.code}`).join('\n'));
      if (parts.key) {
        const texts = keyTexts(parts.key);
        const halves = [texts.certificate, texts.private || texts.public].filter((text) => text !== '');
        if (halves.length > 0) main.push(halves.join('\n'));
        line('expires', str(parts.key, 'expiresOn'));
      }
      if (parts.service !== '' && parts.service !== serviceOf(name || parts.service)) line('service', parts.service);
      line('username', take('username'));
      line('email', take('email'));
      for (const rule of parts.sites) line('website', rule.uri);
      const holder = take('cardholder');
      if (holder !== name) line(parts.slots.has('number') ? 'cardholder' : 'fullName', holder);
      line('title', take('title'));
      line('firstName', take('givenName'));
      line('middleName', take('middleName'));
      line('lastName', take('familyName'));
      line('company', take('company'));
      line('phone', take('phone'));
      line('birthDate', take('birthDate'));
      line('address', addressText(parts.address));
      line('brand', take('brand'));
      line('expires', expiryText(parts));
      break;
    }
    case 'key': {
      holdsKey = true;
      if (!found) throw new ConvertError('nothingFound');
      if (found.type === 'unread') {
        kind = found.form;
        paste = { key: found.key, certificate: found.certificate };
      } else if (found.type === 'pgp') {
        kind = 'pgp-key';
        data = {
          kind: 'pgp',
          algorithm: 'pgp',
          private: found.private,
          public: found.public,
          protected: pgpSecretProtected(found.private) ? true : undefined,
          origin: 'imported',
        };
        const open = found.public === undefined ? '' : `\n${armor('PGP PUBLIC KEY BLOCK', found.public)}`;
        paste = { key: armor('PGP PRIVATE KEY BLOCK', found.private) + open };
      } else {
        const certificate = found.type === 'certificate' ? found.pem : undefined;
        kind = certificate === undefined ? 'ssh-key' : 'certificate';
        data = {
          kind: certificate === undefined ? 'ssh' : 'signing',
          ...found.material,
          origin: 'imported',
          certificate,
        };
        paste = { key: armor('PRIVATE KEY', found.material.private), certificate };
      }
      break;
    }
  }

  // ---- What the new type has no place for ----
  rest.put('username', slots.get('username'));
  rest.put('email', slots.get('email'));
  rest.put('password', slots.get('password'), true);
  rest.put('cardholder', slots.get('cardholder'));
  rest.put('title', slots.get('title'));
  rest.put('firstName', slots.get('givenName'));
  rest.put('middleName', slots.get('middleName'));
  rest.put('lastName', slots.get('familyName'));
  rest.put('company', slots.get('company'));
  rest.put('phone', slots.get('phone'));
  rest.put('birthDate', slots.get('birthDate'));
  rest.put('number', slots.get('number'), true);
  rest.put('brand', slots.get('brand'));
  rest.put('cvv', slots.get('cvv'), true);
  rest.put('pin', slots.get('pin'), true);
  if (!holdsExpiry) rest.put('expires', expiryText(parts));
  if (!holdsSites) for (const rule of parts.sites) rest.put('website', rule.uri);
  if (!holdsAddress) rest.put('address', addressText(parts.address));
  if (!holdsDocuments) putDocuments(rest, parts.documents);
  if (!holdsCodes) for (const entry of parts.codes) rest.put(entry.used === true ? 'usedCode' : 'code', entry.code, true);
  if (!holdsService && parts.service !== '' && parts.service !== name) rest.put('service', parts.service);
  if (!holdsOtp && parts.otp) rest.put('secret', otpAddress(parts.otp), true);
  if (!holdsKey && parts.key) {
    const texts = keyTexts(parts.key);
    rest.put('privateKey', texts.private, true);
    rest.put('certificate', texts.certificate);
    if (texts.private === '') rest.put('publicKey', texts.public);
    rest.put('expires', str(parts.key, 'expiresOn'));
  }
  for (const entry of parts.extras) rest.put(entry.label, entry.value, entry.secret);

  const fields = [...parts.fields, ...rest.fields];
  const own = [parts.note, ...rest.more].filter((text) => text !== '').join('\n\n');
  if (to === 'note') {
    const text = [main.join('\n\n'), lines.join('\n'), own].filter((part) => part !== '').join('\n\n');
    data = { title: name, name, text };
  } else {
    data = { name, ...data, ...noteMembers(kind, own === '' ? undefined : own) };
    if (holdsSites && parts.sites.length > 0) Object.assign(data, writeWebsites(parts.sites));
  }
  if (fields.length > 0) data['fields'] = fields;
  return { kind: to === 'code' ? 'otp' : to === 'backupCodes' ? 'backup-codes' : kind, data, paste };
}

/** Whether an item keeps earlier versions or passwords, which stay with it. */
function hasHistory(data: ItemData): boolean {
  return filled(data['history']) || filled(data['previousPasswords']) || filled(data['passwordHistory']);
}

const KEY_KINDS = new Set(['ssh-key', 'pgp-key', 'certificate']);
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
  return { ...out, ...written };
}

export interface ConvertOptions {
  id: string;
  /** Epoch ms. */
  now: number;
  label: ConvertLabel;
}

/**
 * The new item of type `to`, filled from `source`: the person checks it in the type's form before it
 * is saved. Its links are not in it.
 */
export async function convertEntry(source: ConvertSource, to: TargetKind, options: ConvertOptions): Promise<Converted> {
  const kind = convertKindOf(source.kind);
  if (kind === null || !canConvert(source) || kind === to || (kind === 'safeCode' && to !== 'note')) {
    throw new ConvertError('notConvertible');
  }
  const held = source.data as ItemData;
  const parts = partsOf(source, kind);
  const notices: ConvertNotice[] = [];
  let key: KeyFound | undefined;
  if (to === 'key') key = await takeKey(parts);
  else if (to === 'code') takeOtp(parts);
  else if (to === 'backupCodes') {
    if (takeCodes(parts)) notices.push('codesUnsure');
  } else readNote(parts, to);

  const built = build(parts, to, key, options.label);
  const data: ItemData = {
    id: options.id,
    ...built.data,
    ...pinMembers(built.kind, held['pinned'] === true || held['favorite'] === true),
    addedAt: options.now,
    updatedAt: options.now,
  };
  for (const member of ['tags', 'folder'] as const) {
    if (held[member] !== undefined) data[member] = held[member];
  }
  for (const member of Object.keys(data)) if (data[member] === undefined) delete data[member];

  if (filled(held['attachments']) || held['file'] !== undefined) notices.push('filesStay');
  if (hasHistory(held)) notices.push('historyStays');
  return { kind: built.kind, data, notices, ...(built.paste ? { paste: built.paste } : {}) };
}
