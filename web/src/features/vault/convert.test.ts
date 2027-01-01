import { describe, expect, it } from 'vitest';
import { allowedTypes, canConvert, convertEntry, convertTargets, type TargetKind, withForm } from './convert';
import fixtures from './convert.fixture.json';
import { certificateOf } from './forms/certFixture';
import { generateEd25519, toB64 } from './forms/keyMaterial';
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

  it('takes codes set apart by spaces, a tab or a comma as codes, though their digits make a card number', async () => {
    for (const gap of ['   ', '\t', ', ']) {
      const source = note(`1234 5678${gap}2345 6789`);
      const made = await convertEntry(source, 'backupCodes', MAKING);
      expect(made.data['codes']).toEqual([
        { code: '1234 5678', used: false },
        { code: '2345 6789', used: false },
      ]);
      expect(await suggested(source)).not.toContain('card');
    }
  });

  it('takes a printed card number for no code, unless other lines are codes like its groups', async () => {
    const card = await convertEntry(note('abcd-1234\n4111 1111 1111 1111'), 'backupCodes', MAKING);
    expect(card.data['codes']).toEqual([{ code: 'abcd-1234', used: false }]);
    expect(card.data['note']).toBe('4111 1111 1111 1111');
    const codes = await convertEntry(note('3456\n7890\n4111 1111 1111 1111'), 'backupCodes', MAKING);
    expect(codes.data['codes']).toContainEqual({ code: '4111', used: false });
    expect(codes.data['note']).toBeUndefined();
  });

  it.each(['setup key', 'Secret key', 'Setup code', 'Authenticator key', 'Clé secrète', 'Clé de configuration'])(
    'reads a secret printed in groups after "%s", in either case',
    async (label) => {
      for (const secret of ['JBSW Y3DP EHPK 3PXP', 'jbsw y3dp ehpk 3pxp']) {
        const made = await convertEntry(note(`${label}: ${secret}`), 'code', MAKING);
        expect(made.data['secret']).toBe('JBSWY3DPEHPK3PXP');
      }
    },
  );

  it('reads a setup key under the labels services use', async () => {
    for (const label of ['MFA', 'Manual entry key', "Clé d'authentification", 'Two-factor key']) {
      const made = await convertEntry(note(`${label}: JBSW Y3DP EHPK 3PXP`), 'code', MAKING);
      expect(made.data['secret']).toBe('JBSWY3DPEHPK3PXP');
    }
  });

  it('takes no unlabelled words for a secret', async () => {
    const offered = (await convertTargets(note('that with from them'))).map((found) => found.kind);
    expect(offered).not.toContain('code');
  });

  it('takes each short line of a note as a code to check when none is one for certain', async () => {
    const long = 'These are the words the bank read to me over the telephone when I opened it.';
    const made = await convertEntry(note(`apple banana\n\ncherry\n${long}`), 'backupCodes', MAKING);
    expect(made.data['codes']).toEqual([
      { code: 'apple banana', used: false },
      { code: 'cherry', used: false },
    ]);
    expect(made.data['note']).toBe(long);
    expect(made.notices).toEqual(['codesUnsure']);
  });

  it('leaves the codes empty and the note in place for another item than a note', async () => {
    const made = await convertEntry({ kind: 'login', data: { name: 'Shop', note: 'cherry' } }, 'backupCodes', MAKING);
    expect(made.data['codes']).toEqual([]);
    expect(made.data['note']).toBe('cherry');
    expect(made.notices).toEqual([]);
  });

  it('gives no more websites than the form takes, and keeps the others', async () => {
    const urls = Array.from({ length: 60 }, (_, at) => `https://site${at}.example`);
    const made = await convertEntry({ kind: 'login', data: { name: 'Sites', urls } }, 'backupCodes', MAKING);
    expect(made.data['urls']).toHaveLength(50);
    expect(fieldsOf(made.data).map((held) => held.value)).toEqual(urls.slice(50));
    const lines = await convertEntry(note(urls.join('\n')), 'login', MAKING);
    expect(lines.data['urls']).toHaveLength(50);
    expect(lines.data['note']).toBe(urls.slice(50).join('\n'));
  });

  it('drops the draft’s address list once a form wrote the websites anew', () => {
    const converted = { kind: 'otp', data: { urls: ['https://a.example'], websites: ['a.example'] }, notices: [] };
    expect(withForm(converted, { websites: undefined, uris: undefined })).not.toHaveProperty('urls');
    expect(withForm(converted, {})['urls']).toEqual(['https://a.example']);
  });

  it('leaves no stray "Exp" behind the expiry', async () => {
    const made = await convertEntry(note('4111 1111 1111 1111\nExp 09/28'), 'card', MAKING);
    expect(made.data).toMatchObject({ expMonth: 9, expYear: 2028 });
    expect(made.data['note']).toBeUndefined();
  });

  it('carries the wish to be asked for the password again, and offers only types that can ask', async () => {
    const source = note('abcd-1234', { reprompt: 1 });
    expect(allowedTypes(source)).toEqual(['login', 'code', 'backupCodes', 'card', 'identity']);
    for (const to of ['login', 'backupCodes', 'card', 'identity'] as const) {
      expect((await convertEntry(source, to, MAKING)).data['reprompt']).toBe(1);
    }
  });

  it('reads 40,000 lines in linear time', async () => {
    const lines = Array.from({ length: 40_000 }, (_, at) => (at % 2 === 0 ? `number: ${at}` : `some words on line ${at}`));
    const source = note(lines.join('\n'));
    const started = performance.now();
    await convertTargets(source);
    for (const to of ['login', 'card', 'identity', 'backupCodes'] as const) await convertEntry(source, to, MAKING);
    // Five readings of the whole note, each well under half a second.
    expect(performance.now() - started).toBeLessThan(2_500);
  }, 20_000);

  it('suggests nothing from a text past 256 KB', async () => {
    expect(await suggested(note(`password: made-up\n${'abcd-1234\n'.repeat(30_000)}`))).toEqual([]);
  });
});

describe('what is read as the apps read it', () => {
  const CARD = '4111 1111 1111 1111';

  it('takes the date named as the expiry, never the one a card is valid from', async () => {
    const made = await convertEntry(note(`${CARD}\nValid from 01/20\nValid thru 01/25`), 'card', MAKING);
    expect(made.data).toMatchObject({ expMonth: 1, expYear: 2025, validFromMonth: 1, validFromYear: 2020 });
    expect(made.data['note']).toBeUndefined();
    const two = await convertEntry(note(`${CARD}\n01/20\n01/25`), 'card', MAKING);
    expect(two.data['expYear']).toBeUndefined();
    expect(two.data['note']).toBe('01/20\n01/25');
  });

  it('doesn’t give a user the password of the next one', async () => {
    const made = await convertEntry(note('user: ada\nuser: bob\npassword: made-up'), 'login', MAKING);
    expect(made.data['username']).toBe('ada');
    expect(made.data['password']).toBeUndefined();
    expect(made.data['note']).toBe('user: bob\npassword: made-up');
    const own = await convertEntry(note('user: ada\npassword: made-up\nuser: bob'), 'login', MAKING);
    expect(own.data['password']).toBe('made-up');
  });

  it('keeps the words before a number that don’t name it', async () => {
    const made = await convertEntry(note(`Visa of my mother: ${CARD}`), 'card', MAKING);
    expect(made.data['note']).toBe('Visa of my mother:');
    expect((await convertEntry(note(`Card number: ${CARD}`), 'card', MAKING)).data['note']).toBeUndefined();
  });

  it('keeps the name of a field used up that said more than what it held', async () => {
    const uri = 'otpauth://totp/a?secret=JBSWY3DPEHPK3PXP';
    const made = await convertEntry(note('', { fields: [{ name: 'Work VPN', value: uri, kind: 'hidden' }] }), 'code', MAKING);
    expect(made.data['note']).toBe('Work VPN');
    expect(made.data['fields']).toBeUndefined();
  });

  it('reads website rules back from a note as they were', async () => {
    const uris = [
      { uri: 'https://a.example', match: 5 },
      { uri: 'https://b.example/x', match: 3 },
      { uri: 'https://c.example', match: 9 },
    ];
    const held = await convertEntry({ kind: 'login', data: { name: 'Site', uris } }, 'note', MAKING);
    expect(held.data['text']).toBe(
      'neverFill: https://a.example\nwebsiteRule: exact https://b.example/x\n' +
        'websiteRule: {"uri":"https://c.example","match":9}',
    );
    const back = await convertEntry({ kind: 'note', data: held.data }, 'login', MAKING);
    expect(back.data['uris']).toEqual(uris);
    expect(back.data['note']).toBeUndefined();
  });

  it('leaves a website rule it can’t read in the note, and takes no website from it', async () => {
    const lines = 'websiteRule: sometimes https://a.example\nNever fill on: https://b.example c';
    const made = await convertEntry(note(lines), 'login', MAKING);
    expect(made.data['urls']).toBeUndefined();
    expect(made.data['uris']).toBeUndefined();
    expect(made.data['note']).toBe(lines);
    const french = await convertEntry(note('Ne jamais remplir sur: b.example'), 'login', MAKING);
    expect(french.data['uris']).toEqual([{ uri: 'b.example', match: 5 }]);
  });

  it('splits a part of a codes field at its spaces only when every piece is a code', async () => {
    const fields = [{ name: 'Recovery codes', value: 'use these wisely, abcd1234 efgh5678', kind: 'hidden' }];
    const made = await convertEntry(note('', { fields }), 'backupCodes', MAKING);
    expect((made.data['codes'] as Array<{ code: string }>).map((held) => held.code)).toEqual([
      'use these wisely',
      'abcd1234',
      'efgh5678',
    ]);
  });

  it('keeps when a code was used through another type and back', async () => {
    const codes = [
      { code: 'a1b2c-d3e4f', used: true, usedAt: 1_700_000_000_000 },
      { code: 'f6g7h-8i9j0', used: false },
    ];
    const held = await convertEntry({ kind: 'backup-codes', data: { serviceName: 'GitHub', codes } }, 'note', MAKING);
    expect(fieldsOf(held.data)).toEqual([{ name: 'usedOn', value: 'a1b2c-d3e4f 2023-11-14T22:13:20.000Z', kind: 'hidden' }]);
    const back = await convertEntry({ kind: 'note', data: held.data }, 'backupCodes', MAKING);
    expect(back.data['codes']).toEqual(codes);
    expect(back.data['fields']).toBeUndefined();
  });

  it('moves a long value out of a note over its limit into a field', async () => {
    const username = 'u'.repeat(10_001);
    const made = await convertEntry({ kind: 'login', data: { name: 'Site', username } }, 'note', MAKING);
    expect(made.data['text']).toBe('');
    expect(fieldsOf(made.data)).toEqual([{ name: 'username', value: username, kind: 'text' }]);
  });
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

  it.each(['', '"', "'"])('is found with its line breaks written out, inside %s quotes', async (quote) => {
    const key = await generateEd25519();
    const written = `${pem('PRIVATE KEY', key.private)}\n`.replaceAll('\n', '\\n');
    const made = await convertEntry(note(`Deploy key\n${quote}${written}${quote}`), 'key', MAKING);
    expect(made.data['private']).toBe(key.private);
    expect(made.data['note']).toBe('Deploy key');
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

  it('takes the certificate of its own public key only', async () => {
    const key = await generateEd25519();
    const other = await generateEd25519();
    const own = certificateOf(key.public).trim();
    const not = certificateOf(other.public).trim();
    const made = await convertEntry(note(`${pem('PRIVATE KEY', key.private)}\n\n${not}\n\n${own}`), 'key', MAKING);
    expect(made.kind).toBe('certificate');
    expect(made.data['certificate']).toBe(own);
    expect(made.data['note']).toBe(not);
    const alone = await convertEntry(note(`${pem('PRIVATE KEY', key.private)}\n\n${not}`), 'key', MAKING);
    expect(alone.kind).toBe('ssh-key');
    expect(alone.data['note']).toBe(not);
  });

  it('leaves the certificate in the note of a key said to be an SSH one', async () => {
    const key = await generateEd25519();
    const own = certificateOf(key.public).trim();
    const made = await convertEntry(note(`Key type: ssh\n${pem('PRIVATE KEY', key.private)}\n${own}`), 'key', MAKING);
    expect(made.kind).toBe('ssh-key');
    expect(made.data['certificate']).toBeUndefined();
    expect(made.paste?.certificate).toBeUndefined();
    expect(made.data['note']).toBe(own);
  });

  it('leaves the certificate beside a key it can’t read', async () => {
    const both = `${pem('ENCRYPTED PRIVATE KEY', 'A'.repeat(120))}\n${certificateOf((await generateEd25519()).public).trim()}`;
    const made = await convertEntry(note(both), 'key', MAKING);
    expect(made.kind).toBe('ssh-key');
    expect(made.paste?.certificate).toBeUndefined();
    expect(made.data['note']).toBe(both);
  });

  it('leaves a PGP export of two secret keys in the note, and takes the first', async () => {
    const first = Uint8Array.of(0xc5, 2, 4, 1);
    const block = pem('PGP PRIVATE KEY BLOCK', toB64(Uint8Array.of(...first, 0xc5, 2, 4, 2)));
    const made = await convertEntry(note(block), 'key', MAKING);
    expect(made.kind).toBe('pgp-key');
    expect(made.data['private']).toBe(toB64(first));
    expect(made.data['note']).toBe(block);
  });

  it('takes a wrapped PGP key whole, its short last line with it', async () => {
    const bytes = Uint8Array.from([0xc5, 100, 4, ...new Array<number>(99).fill(0)]);
    const lines = toB64(bytes).match(/.{1,64}/g) as string[];
    const made = await convertEntry(note(lines.join('\n')), 'key', MAKING);
    expect(made.data['private']).toBe(toB64(bytes));
    expect(made.data['note']).toBeUndefined();
  });

  it('keeps a date beside a PGP key in the note, which holds no expiry date', async () => {
    const block = pem('PGP PRIVATE KEY BLOCK', toB64(Uint8Array.of(0xc5, 2, 4, 1)));
    const made = await convertEntry(note(`Expires: 2030-01-02\n${block}`), 'key', MAKING);
    expect(made.data['expiresOn']).toBeUndefined();
    expect(made.data['note']).toBe('Expires: 2030-01-02');
  });

  it('is not a public key', async () => {
    const key = await generateEd25519();
    const offered = (await convertTargets(note(key.public))).map((found) => found.kind);
    expect(offered).not.toContain('key');
  });
});

describe('the body to save', () => {
  it('does not bring back an expiry date the form was emptied of', () => {
    const draft = { kind: 'ssh-key', notices: [], data: { id: 'new', expiresOn: '2030-01-02' } };
    expect(withForm(draft, { name: 'Deploy' })).toEqual({ id: 'new', name: 'Deploy' });
  });

  it('does not bring back a field the form was emptied of', () => {
    const draft = { kind: 'login', notices: [], data: { id: 'new', fields: [{ name: 'a', value: 'b' }], addedAt: 1 } };
    expect(withForm(draft, { name: 'Bank' })).toEqual({ id: 'new', name: 'Bank', addedAt: 1 });
  });
});
