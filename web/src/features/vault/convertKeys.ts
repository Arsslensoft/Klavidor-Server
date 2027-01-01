// A private key found in an item's text or custom fields, read with what the web vault reads keys
// with (forms/keyMaterial.ts, import/sshKey.ts). The work is bounded: a few candidates of a bounded
// size, however long the text. A key this vault can't read, such as one locked with a passphrase, is
// handed to its form as if it had been pasted there, and the form judges it.
import { opensshComment, opensshToPkcs8, readImportedSshKey } from '@/import/sshKey';
import { certifies, pgpFirstKey } from './details/keyInfo';
import { type SshMaterial, fromB64, pemBlocks, pgpHalves, readPastedSshKey, toB64 } from './forms/keyMaterial';
import { tidyText } from './convertText';

export type KeyRead = (
  | { type: 'ssh'; material: SshMaterial; openssh: boolean; comment?: string | undefined }
  | { type: 'pgp'; private: string }
  | { type: 'unread'; form: 'ssh-key' | 'pgp-key'; paste: string }
) & {
  /** Only a part of what held it: that stays where it was. */
  partial?: boolean | undefined;
};

/**
 * A key found: `text` is the note's text without it, `field` the place of a custom field that held it
 * and nothing else, and `certificate` the certificate that goes with it, as PEM, in
 * `certificateField` when a field held that and nothing else.
 */
export interface FoundKey {
  key: KeyRead;
  text: string;
  field?: number | undefined;
  certificate?: string | undefined;
  certificateField?: number | undefined;
}

const MAX_KEY_TEXT = 128 * 1024;
const MAX_BLOCKS = 16;
const MAX_RUNS = 6;
const MAX_FIELDS = 8;
/** The shortest base64 of a private key: an Ed25519 key is 64 characters. */
const MIN_BASE64 = 40;

/** The armor of a binary key held as base64: a PKCS#8 key, a certificate or an OpenPGP key. */
export function armor(label: string, body: string): string {
  const lines = body.match(/.{1,64}/g) ?? [];
  const blank = label.startsWith('PGP ') ? '\n' : '';
  return `-----BEGIN ${label}-----\n${blank}${lines.join('\n')}\n-----END ${label}-----`;
}

interface Block {
  label: string;
  /** The block as it is read: line breaks written as `\n` are real ones here. */
  text: string;
  /** Where it is in the text, the quotes and the last written line break around it included. */
  start: number;
  end: number;
}

/** A line break written as the two characters backslash and n, as a PEM in JSON or an env file has it. */
const WRITTEN_BREAK = /(?:\\r)?\\n/g;

/** The whole armoured blocks of a text. */
function blocksOf(text: string): Block[] {
  const out: Block[] = [];
  let at = 0;
  for (let seen = 0; seen < MAX_BLOCKS; seen += 1) {
    let start = text.indexOf('-----BEGIN ', at);
    if (start === -1) break;
    at = start + 11;
    const label = /^[A-Z0-9 ]{1,64}(?=-----)/.exec(text.slice(at, at + 72))?.[0];
    if (label === undefined) continue;
    const close = `-----END ${label}-----`;
    let end = text.indexOf(close, at);
    if (end === -1) continue;
    end += close.length;
    at = end;
    const written = text.slice(start, end);
    let block = written;
    // Written on one line, as `.env` and JSON files hold it: its `\n` and its quotes go with it.
    if (!written.includes('\n')) {
      if (written.includes('\\n')) block = written.replace(WRITTEN_BREAK, '\n').replaceAll('\\/', '/');
      while (text.startsWith('\\n', end) || text.startsWith('\\r', end)) end += 2;
      const quote = text.charAt(start - 1);
      if ((quote === '"' || quote === "'") && text.charAt(end) === quote) {
        start -= 1;
        end += 1;
      }
    }
    out.push({ label, text: block, start, end });
  }
  return out;
}

/** The text without a block. */
const without = (text: string, block: Block): string => tidyText(`${text.slice(0, block.start)}${text.slice(block.end)}`);

/** Whether a text is the block and nothing else. */
const isOnly = (text: string, block: Block): boolean => block.start === 0 && block.end === text.length;

const isBase64 = (text: string): boolean => /^[A-Za-z0-9+/]+={0,2}$/.test(text);

/** The bytes of a run of base64 when they can be a private key: DER, OpenSSH, OpenPGP, or an armoured text. */
function keyBytes(text: string): Uint8Array | undefined {
  if (text.length < MIN_BASE64 || text.length > MAX_KEY_TEXT || !isBase64(text)) return undefined;
  let bytes: Uint8Array;
  try {
    bytes = fromB64(text);
  } catch {
    return undefined;
  }
  if (bytes.length <= 16) return undefined;
  const head = new TextDecoder().decode(bytes.subarray(0, 4096));
  const plausible =
    [0x30, 0x94, 0x95, 0xc5].includes(bytes[0] ?? 0) || head.startsWith('openssh-key-v1\0') || head.includes('-----BEGIN ');
  return plausible ? bytes : undefined;
}

interface Run {
  base64: string;
  /** What it is ordered by: the length without a last line that may not belong to it. */
  size: number;
  from: number;
  to: number;
  /** The run is one word of its line, which keeps the rest. */
  word?: boolean | undefined;
}

/** The runs of base64 in a text, whole lines joined or a long word of a line, the longest first, each with the text without it. */
function runsOf(text: string): Array<{ base64: string; without: string }> {
  const lines = text.split(/\r\n|\r|\n/);
  const runs: Run[] = [];
  const full = (line: string) => line.length >= 16 && isBase64(line);
  let i = 0;
  while (i < lines.length) {
    let line = (lines[i] as string).trim();
    if (!full(line)) {
      for (const word of line.split(/[\s:"]+/)) {
        if (word.length >= MIN_BASE64 && isBase64(word)) {
          runs.push({ base64: word, size: word.length, from: i, to: i + 1, word: true });
        }
      }
      i += 1;
      continue;
    }
    const joined: string[] = [];
    let j = i;
    let padded = false;
    while (j < lines.length && !padded && full((line = (lines[j] as string).trim()))) {
      joined.push(line);
      padded = line.endsWith('=');
      j += 1;
    }
    const run = joined.join('');
    runs.push({ base64: run, size: run.length, from: i, to: j });
    // The last line of wrapped base64 is short, and a word under it looks the same: the run is tried
    // alone first, so that a word of the text is never taken with a whole key.
    if (!padded && j < lines.length) {
      const tail = (lines[j] as string).trim();
      if (tail !== '' && isBase64(tail)) runs.push({ base64: `${run}${tail}`, size: run.length, from: i, to: j + 1 });
    }
    i = j;
  }
  // Worked out only for the runs that are tried.
  const rest = (run: Run) => {
    const instead = run.word ? (lines[run.from] as string).replace(run.base64, '').trim() : '';
    return tidyText([...lines.slice(0, run.from), instead, ...lines.slice(run.to)].join('\n'));
  };
  return runs
    .filter((run) => run.base64.length >= MIN_BASE64 && run.base64.length <= MAX_KEY_TEXT)
    .sort((a, b) => b.size - a.size)
    .slice(0, MAX_RUNS)
    .map((run) => ({ base64: run.base64, without: rest(run) }));
}

interface Candidate {
  input: { block: Block } | { bytes: Uint8Array } | { bare: string };
  text: string;
  field?: number | undefined;
}

export interface KeyField {
  index: number;
  value: string;
}

function* candidates(text: string, fields: readonly KeyField[]): Generator<Candidate> {
  if (text.length <= MAX_KEY_TEXT) {
    for (const block of blocksOf(text)) {
      if (block.label.includes('PRIVATE KEY')) yield { input: { block }, text: without(text, block) };
    }
    // A key without markers: each run of base64, then the whole text when it is base64 and nothing else.
    for (const run of runsOf(text)) {
      const bytes = keyBytes(run.base64);
      if (bytes) yield { input: { bytes }, text: run.without };
    }
    const whole = text.trim();
    const onlyBase64 = whole.split(/\r\n|\r|\n/).every((line) => line.trim() === '' || isBase64(line.trim()));
    if (whole.length >= MIN_BASE64 && onlyBase64) yield { input: { bare: whole }, text: '' };
  }
  let tried = 0;
  for (const { index, value: held } of fields) {
    const value = held.trim();
    if (value.length < MIN_BASE64 || value.length > MAX_KEY_TEXT || tried >= MAX_FIELDS) continue;
    tried += 1;
    const blocks = blocksOf(value);
    for (const block of blocks) {
      if (block.label.includes('PRIVATE KEY')) yield { input: { block }, text, field: isOnly(value, block) ? index : undefined };
    }
    if (blocks.length === 0) {
      const bytes = keyBytes(value.replace(/\s/g, ''));
      if (bytes) yield { input: { bytes }, text, field: index };
    }
  }
}

/** The first key of a PGP export: the others are not read. Undefined for one that isn't whole. */
function pgpKey(half: string): KeyRead | undefined {
  const bytes = fromB64(half);
  const first = pgpFirstKey(bytes);
  if (!first) return undefined;
  return first.length === bytes.length ? { type: 'pgp', private: half } : { type: 'pgp', private: toB64(first), partial: true };
}

/** The comment an OpenSSH key was made with. */
function commentOf(block: string): string | undefined {
  const body = pemBlocks(block)[0]?.body;
  return body === undefined ? undefined : opensshComment(fromB64(body)) || undefined;
}

async function readBlock(block: Block): Promise<KeyRead | undefined> {
  if (block.label === 'PGP PRIVATE KEY BLOCK') {
    const half = pgpHalves(block.text)?.private;
    return (half === undefined ? undefined : pgpKey(half)) ?? { type: 'unread', form: 'pgp-key', paste: block.text };
  }
  const material = await readImportedSshKey(block.text);
  if (!material) return { type: 'unread', form: 'ssh-key', paste: block.text };
  const openssh = block.label === 'OPENSSH PRIVATE KEY';
  return { type: 'ssh', material, openssh, comment: openssh ? commentOf(block.text) : undefined };
}

async function readBytesAsKey(bytes: Uint8Array): Promise<KeyRead | undefined> {
  const head = new TextDecoder().decode(bytes.subarray(0, 32));
  if (head.startsWith('openssh-key-v1\0')) {
    const pkcs8 = await opensshToPkcs8(bytes).catch(() => undefined);
    const material = pkcs8 === undefined ? undefined : await readPastedSshKey(pkcs8);
    return material
      ? { type: 'ssh', material, openssh: true, comment: opensshComment(bytes) || undefined }
      : { type: 'unread', form: 'ssh-key', paste: armor('OPENSSH PRIVATE KEY', toB64(bytes)) };
  }
  if (bytes[0] === 0x30) {
    const material = await readPastedSshKey(toB64(bytes));
    return material ? { type: 'ssh', material, openssh: false } : undefined;
  }
  if (bytes[0] === 0x94 || bytes[0] === 0x95 || bytes[0] === 0xc5) {
    const half = pgpHalves(armor('PGP PRIVATE KEY BLOCK', toB64(bytes)))?.private;
    return half === undefined ? undefined : pgpKey(half);
  }
  const text = new TextDecoder().decode(bytes);
  const block = blocksOf(text).find((found) => found.label.includes('PRIVATE KEY'));
  const key = block ? await readBlock(block) : undefined;
  // A text that says more than the one block stays.
  return key && block && block.text.trim() !== text.trim() ? { ...key, partial: true } : key;
}

async function read(input: Candidate['input']): Promise<KeyRead | undefined> {
  try {
    if ('block' in input) return await readBlock(input.block);
    if ('bytes' in input) return await readBytesAsKey(input.bytes);
    const material = await readPastedSshKey(input.bare);
    return material ? { type: 'ssh', material, openssh: false } : undefined;
  } catch {
    // Nothing of a key leaves in an error.
    return undefined;
  }
}

/** The first certificate of the key that is `spki` in `text`. Another key's certificate is none of its. */
const certificateIn = (text: string, spki: string): Block | undefined =>
  blocksOf(text).find((block) => block.label.endsWith('CERTIFICATE') && certifies(block.text, spki));

/**
 * The key found, with its certificate for the kinds that can have one. A key this can't read has no
 * public half to tell its certificate by, so that stays where it is.
 */
function withCertificate(key: KeyRead, candidate: Candidate, fields: readonly KeyField[]): FoundKey {
  const found: FoundKey = { key, text: candidate.text, field: candidate.field };
  if (key.type !== 'ssh' || key.openssh) return found;
  const spki = key.material.public;
  const beside = certificateIn(candidate.text, spki);
  if (beside) return { ...found, text: without(candidate.text, beside), certificate: beside.text };
  for (const { index, value } of fields) {
    if (index === candidate.field || value.length > MAX_KEY_TEXT) continue;
    // Only a field that is a certificate and nothing else is taken.
    const certificate = certificateIn(value.trim(), spki);
    if (certificate && isOnly(value.trim(), certificate)) return { ...found, certificate: certificate.text, certificateField: index };
  }
  return found;
}

/**
 * The first private key in `text` or else in `fields`; a public key alone is none. Without
 * `certificate` none is looked for.
 */
export async function findKey(
  text: string,
  fields: readonly KeyField[],
  { certificate = true }: { certificate?: boolean } = {},
): Promise<FoundKey | undefined> {
  let unread: FoundKey | undefined;
  for (const candidate of candidates(text, fields)) {
    const key = await read(candidate.input);
    if (!key) continue;
    if (key.type !== 'unread') {
      // A key that is only a part of what held it takes nothing away from it.
      const from = key.partial ? { ...candidate, text, field: undefined } : candidate;
      return certificate ? withCertificate(key, from, fields) : { key, text: from.text, field: from.field };
    }
    // Kept as it is, in the note too: the form judges it. A key that reads is preferred.
    unread ??= { key, text };
  }
  return unread;
}
