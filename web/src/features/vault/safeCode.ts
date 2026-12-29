// Safe codes (kind `safe-code`, kemlock-core `SafeCode` and `safe_code_otp.dart`): two people hold one
// secret, and on a call one asks the other to read two words or six digits. The derivation matches the
// apps' byte for byte (safeCode.test.ts holds core's vectors). Pure and WebCrypto only; the secret is
// never logged or kept.
import { base32Decode, hotp } from './details/otp';
import type { ItemData } from './vault';

/** The usual time between two codes, and the one of the compatibility mode, in seconds. */
export const DEFAULT_PERIOD = 300;
export const COMPAT_PERIOD = 30;
const MIN_PERIOD = 15;
const MAX_PERIOD = 86400;
/** For how long after a change the code before it is still shown. */
const GRACE_SECONDS = 45;
/** The word list every client writes, and the only one this vault has. */
export const WORDLIST = 'eff_en';
const WORDLIST_LENGTH = 7776;
const WORDS_DOMAIN = 'kemlock-safe-words-v1';
const SECRET_BYTES = 20;
export const DEFAULT_ISSUER = 'Klavidor Safe Code';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export interface SafeCode {
  name: string;
  secret: string;
  period: number;
  wordlist: string;
  /** When the secret was last replaced, in epoch ms. */
  rotatedAt: number | undefined;
}

/** A whole number, also from one written with a fraction (core's `asInt`). */
function whole(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? Math.round(value) : undefined;
}

/** A stored body as core's `SafeCode.fromJson` reads it. */
export function safeCodeOf(data: ItemData | null | undefined): SafeCode {
  const text = (key: string) => {
    const value = data?.[key];
    return typeof value === 'string' ? value : '';
  };
  const period = whole(data?.['period']);
  return {
    name: text('name'),
    secret: text('secret'),
    period: period !== undefined && period >= MIN_PERIOD && period <= MAX_PERIOD ? period : DEFAULT_PERIOD,
    wordlist: text('wordlist').trim() || WORDLIST,
    rotatedAt: whole(data?.['rotatedAt']),
  };
}

/** Upper-case base32 of at least 10 bytes (core's `isValidSecret`). */
export function isValidSecret(secret: string): boolean {
  return /^[A-Z2-7]+=*$/.test(secret) && base32Decode(secret).length >= 10;
}

function base32Encode(bytes: Uint8Array): string {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32.charAt((value >>> bits) & 31);
    }
  }
  if (bits > 0) out += BASE32.charAt((value << (5 - bits)) & 31);
  return out;
}

/** A new random secret, as it is stored. */
export function newSecret(): string {
  return base32Encode(crypto.getRandomValues(new Uint8Array(SECRET_BYTES)));
}

export function isCompatibilityMode(period: number): boolean {
  return period <= COMPAT_PERIOD;
}

/** The window `nowSec` is in. */
export function counterAt(period: number, nowSec: number): number {
  return Math.floor(nowSec / period);
}

function elapsedAt(period: number, nowSec: number): number {
  return nowSec - counterAt(period, nowSec) * period;
}

/** Seconds before the code changes, from the period down to 1. */
export function remainingAt(period: number, nowSec: number): number {
  return period - elapsedAt(period, nowSec);
}

/** Whether the code before is shown too: just after a change, and always in compatibility mode. */
export function showsPrevious(period: number, nowSec: number): boolean {
  return isCompatibilityMode(period) || elapsedAt(period, nowSec) < GRACE_SECONDS;
}

/** The six digits of a window; undefined when the secret can't be used. */
export async function digitsAt(code: SafeCode, counter: number): Promise<string | undefined> {
  if (!isValidSecret(code.secret)) return undefined;
  return hotp(
    { secret: code.secret, type: 'totp', algorithm: 'SHA1', digits: 6, period: code.period, counter },
    counter,
  );
}

/** The places of the two words in a list of `length`: never the same word twice. */
export async function wordIndices(key: Uint8Array, counter: number, length: number): Promise<[number, number]> {
  const hmac = await crypto.subtle.importKey('raw', key as Uint8Array<ArrayBuffer>, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
  ]);
  const domain = new TextEncoder().encode(WORDS_DOMAIN);
  // Draws at or above the limit are thrown away, so every word is as likely as any other.
  const below = (n: number) => 2 ** 32 - (2 ** 32 % n);
  let first: number | undefined;
  for (let block = 0; block < 256; block += 1) {
    const message = new Uint8Array(domain.length + 8 + (block > 0 ? 1 : 0));
    message.set(domain, 0);
    const view = new DataView(message.buffer);
    view.setUint32(domain.length, Math.floor(counter / 2 ** 32));
    view.setUint32(domain.length + 4, counter >>> 0);
    if (block > 0) message[message.length - 1] = block;
    const mac = new DataView(await crypto.subtle.sign('HMAC', hmac, message));
    for (let at = 0; at < 32; at += 4) {
      const draw = mac.getUint32(at);
      if (first === undefined) {
        if (draw < below(length)) first = draw % length;
      } else if (draw < below(length - 1)) {
        const raw = draw % (length - 1);
        return [first, raw >= first ? raw + 1 : raw];
      }
    }
  }
  throw new Error('no words');
}

/**
 * The word list a code names, loaded when first needed. Undefined for a list this vault doesn't have, or
 * one that isn't whole: the digits are then all there is to show, never a word from another list.
 */
export async function wordListOf(wordlist: string): Promise<string[] | undefined> {
  if (wordlist !== WORDLIST) return undefined;
  const { words } = await import('@/lib/approvalPhrase');
  const list = words();
  return list.length === WORDLIST_LENGTH ? list : undefined;
}

/** The two words of a window; undefined when the list or the secret can't be used. */
export async function wordsAt(code: SafeCode, counter: number): Promise<[string, string] | undefined> {
  if (!isValidSecret(code.secret)) return undefined;
  const list = await wordListOf(code.wordlist);
  if (!list) return undefined;
  const [first, second] = await wordIndices(base32Decode(code.secret), counter, list.length);
  const a = list[first];
  const b = list[second];
  return a !== undefined && b !== undefined ? [a, b] : undefined;
}

export function formatWords([first, second]: [string, string]): string {
  return `${first} · ${second}`;
}

/** "482910" as it is read out: "482 910". */
export function formatDigits(digits: string): string {
  return `${digits.slice(0, 3)} ${digits.slice(3)}`;
}

/** The time left as the apps write it: "4:05", or "12s" for a period under a minute. */
export function formatRemaining(period: number, seconds: number): string {
  if (period < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

/** A name in an address: no control or direction characters, at most 128 characters. */
function sanitise(value: string, fallback: string): string {
  const clean = value.replace(/[\u0000-\u001F\u007F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '').trim();
  if (clean === '') return fallback;
  const points = [...clean];
  return points.length > 128 ? points.slice(0, 128).join('').trim() : clean;
}

/**
 * The link of the QR code another phone scans (core's `buildSafeCodeUri`); undefined for a code it
 * can't be made of.
 */
export function safeCodeUri(code: SafeCode, issuer = DEFAULT_ISSUER): string | undefined {
  if (!isValidSecret(code.secret)) return undefined;
  const key = base32Decode(code.secret);
  if (key.length > 128) return undefined;
  const secret = base32Encode(key);
  const label = encodeURIComponent(sanitise(code.name, 'Safe Code'));
  const by = encodeURIComponent(sanitise(issuer, DEFAULT_ISSUER));
  // Every code is offered with the one list the clients have.
  return (
    `otpauth://totp/${by}:${label}?issuer=${by}&secret=${encodeURIComponent(secret)}` +
    `&algorithm=SHA1&digits=6&period=${code.period}&kemlock=safe_code&wordlist=${WORDLIST}`
  );
}
