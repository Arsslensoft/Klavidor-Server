import { describe, expect, it } from 'vitest';
import { allowedTypes, canConvert, convertEntry, convertTargets, type TargetKind, withForm } from './convert';
import fixtures from './convert.fixture.json';
import { generateEd25519 } from './forms/keyMaterial';
import type { ItemData } from './vault';
import { readWebsites } from './websites';

interface Case {
  name: string;
  from: { kind: string; body: ItemData };
  to: string;
  expect: { kind: string; body: ItemData };
  notices: string[];
}

const MAKING = { id: 'new', now: 1_800_000_000_000, label: (key: string) => key };

/** The type a stored kind is asked for as. */
const target = (kind: string): TargetKind =>
  kind === 'otp' ? 'code' : kind === 'backup-codes' ? 'backupCodes' : (kind as TargetKind);

/** Websites as the vault reads them: the web writes `urls` and bare `uris` that the apps leave out. */
function comparable(data: ItemData): ItemData {
  const out: ItemData = { ...data };
  const websites = readWebsites(data).map(({ uri, match }) => ({ uri, match }));
  delete out['uris'];
  delete out['urls'];
  delete out['websites'];
  return websites.length === 0 ? out : { ...out, websites };
}

const note = (text: string, more: ItemData = {}) => ({ kind: 'note', data: { name: 'Item', title: 'Item', text, ...more } });

const suggested = async (source: ReturnType<typeof note>) =>
  (await convertTargets(source)).filter((found) => found.suggested).map((found) => found.kind);

const fieldsOf = (data: ItemData) => (data['fields'] ?? []) as Array<{ name: string; value: string; kind: string }>;

const pem = (label: string, body: string) => `-----BEGIN ${label}-----\n${body.match(/.{1,64}/g)?.join('\n')}\n-----END ${label}-----`;

describe('the fixture shared with the apps', () => {
  it.each(fixtures as unknown as Case[])('$name', async ({ from, to, expect: wanted, notices }) => {
    const made = await convertEntry({ kind: from.kind, data: from.body }, target(to), MAKING);
    expect(made.kind).toBe(wanted.kind);
    expect(comparable(made.data)).toEqual(comparable(wanted.body));
    expect(made.notices).toEqual(notices);
  });
});

describe('what can change', () => {
  it('offers nothing for a passkey, a file, an item in the Trash, or what names its device', () => {
    expect(canConvert({ kind: 'passkey', data: {} })).toBe(false);
    expect(canConvert({ kind: 'file', data: {} })).toBe(false);
    expect(canConvert({ kind: 'login', data: { trashedAt: '2026-12-31T00:00:00Z' } })).toBe(false);
    expect(canConvert({ kind: 'login', data: { passkeys: [{}] } })).toBe(false);
    expect(canConvert({ kind: 'note', data: { piv: {} } })).toBe(false);
    expect(canConvert({ kind: 'ssh-key', data: { card: {} } })).toBe(false);
    expect(canConvert({ kind: 'login', data: null })).toBe(false);
  });

  it('changes a safe code to a note only, and no item of a space to a contact', () => {
    expect(allowedTypes({ kind: 'safe-code', data: {} })).toEqual(['note']);
    expect(allowedTypes({ kind: 'note', owner: 'space:1', data: {} })).not.toContain('contact');
    expect(allowedTypes({ kind: 'note', owner: 'user:1', data: {} })).toContain('contact');
  });
});

describe('the types suggested', () => {
  it('lists a code and a key only where there is one', async () => {
    const offered = (await convertTargets(note('Call the bank on Monday.'))).map((found) => found.kind);
    expect(offered).toEqual(['login', 'backupCodes', 'card', 'identity', 'contact']);
  });

  it('suggests recovery codes first for a note of them', async () => {
    const targets = await convertTargets(note('a1b2c-d3e4f\n12345-67890'));
    expect(targets[0]).toEqual({ kind: 'backupCodes', suggested: true });
  });

  it('suggests nothing for prose', async () => {
    const prose = 'Remember to water the plants while we are away.\nThe neighbours have the spare set.\nBack in May 2027.';
    expect(await suggested(note(prose))).toEqual([]);
  });

  it('suggests a login for an address and a user name', async () => {
    expect(await suggested(note('https://shop.example\nada@example.com'))).toContain('login');
  });
});

describe('what is read out of a note', () => {
  it('takes no word of prose for a code', async () => {
    const made = await convertEntry(note('Keep these safe.\nabcd1234\nefgh5678'), 'backupCodes', MAKING);
    expect(made.data['codes']).toEqual([
      { code: 'abcd1234', used: false },
      { code: 'efgh5678', used: false },
    ]);
    expect(made.data['note']).toBe('Keep these safe.');
    expect(made.notices).toEqual([]);
  });

  it('guesses no password, and leaves prose in the note', async () => {
    const made = await convertEntry(note('Just a sentence.'), 'login', MAKING);
    expect(made.data['password']).toBeUndefined();
    expect(made.data['note']).toBe('Just a sentence.');
  });

  it('keeps a value with no place as a field, hidden when it is secret', async () => {
    const source = { kind: 'login', data: { name: 'Bank', username: 'ada', password: 'made-up' } };
    const made = await convertEntry(source, 'card', MAKING);
    expect(fieldsOf(made.data)).toEqual([
      { name: 'username', value: 'ada', kind: 'text' },
      { name: 'password', value: 'made-up', kind: 'hidden' },
    ]);
  });

  it('reads a huge note without stalling', async () => {
    // Under the limit that is read, then far past it.
    const read = `${'1 '.repeat(40_000)}\n${'a'.repeat(40_000)}\n${'word '.repeat(8_000)}\n${'x:'.repeat(20_000)}`;
    const huge = `${'word '.repeat(200_000)}\n${'a'.repeat(500_000)}`;
    const started = Date.now();
    await convertTargets(note(read));
    await convertTargets(note(huge));
    expect(Date.now() - started).toBeLessThan(10_000);
  }, 20_000);
});

describe('a key in a note', () => {
  it('is found in prose, and the words around it stay in the note', async () => {
    const key = await generateEd25519();
    const made = await convertEntry(note(`For the build server.\n\n${pem('PRIVATE KEY', key.private)}`), 'key', MAKING);
    expect(made.kind).toBe('ssh-key');
    expect(made.data['private']).toBe(key.private);
    expect(made.data['note']).toBe('For the build server.');
  });

  it('is found as base64 without markers', async () => {
    const key = await generateEd25519();
    const made = await convertEntry(note(key.private), 'key', MAKING);
    expect(made.data['private']).toBe(key.private);
    expect(made.data['note']).toBeUndefined();
  });

  it('is found as the base64 of a PEM', async () => {
    const key = await generateEd25519();
    const made = await convertEntry(note(btoa(pem('PRIVATE KEY', key.private))), 'key', MAKING);
    expect(made.data['private']).toBe(key.private);
  });

  it('is found in a hidden field, which goes with it', async () => {
    const key = await generateEd25519();
    const source = note('', { fields: [{ name: 'key', value: key.private, kind: 'hidden' }] });
    const made = await convertEntry(source, 'key', MAKING);
    expect(made.data['private']).toBe(key.private);
    expect(made.data['fields']).toBeUndefined();
  });

  it('is handed to the form as pasted when it can’t be read here, and stays in the note', async () => {
    const locked = pem('ENCRYPTED PRIVATE KEY', 'A'.repeat(120));
    const made = await convertEntry(note(locked), 'key', MAKING);
    expect(made.paste?.key).toBe(locked);
    expect(made.data['private']).toBeUndefined();
    expect(made.data['note']).toBe(locked);
  });

  it('is not a public key', async () => {
    const key = await generateEd25519();
    const offered = (await convertTargets(note(key.public))).map((found) => found.kind);
    expect(offered).not.toContain('key');
  });
});

describe('the body to save', () => {
  it('does not bring back a field the form was emptied of', () => {
    const draft = { kind: 'login', notices: [], data: { id: 'new', fields: [{ name: 'a', value: 'b' }], addedAt: 1 } };
    expect(withForm(draft, { name: 'Bank' })).toEqual({ id: 'new', name: 'Bank', addedAt: 1 });
  });
});
