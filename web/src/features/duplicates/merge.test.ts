import { sealedData } from '../vault/vault';
import { describe, expect, it } from 'vitest';
import type { VaultItem } from '@/features/vault/vault';
import { login, vaultItem } from '@/test/tools-fixtures';
import {
  allWebsites,
  defaultPicks,
  keepInVault,
  pickFrom,
  placeOf,
  mergeWrites,
  passwordShared,
  planMerge,
  undoWrites,
  vaultsOf,
  websiteKey,
} from './merge';
import { fieldConflicts } from './mergeFill';

const NOW = new Date('2026-11-22T10:00:00Z');

function pair(): [VaultItem, VaultItem] {
  const a = login('Proton Mail', 'sam', 'new-pass', ['proton.me'], {
    folder: 'Work',
    notes: 'Recovery phrase is in the Family safe.',
    tags: ['mail'],
    updatedAt: '2026-11-21T00:00:00Z',
  });
  const b = login('proton.me', 'sam', 'old-pass', ['account.proton.me', 'mail.proton.me'], {
    notes: 'Old account',
    tags: ['work'],
    passkeys: [{ credentialId: 'pk1', rpId: 'proton.me' }],
    updatedAt: '2026-08-12T00:00:00Z',
  });
  return [a, b];
}

describe('defaultPicks', () => {
  it('takes every field from the first item and keeps every website and passkey', () => {
    const [a, b] = pair();
    const picks = defaultPicks([a, b]);
    expect(picks.keepId).toBe(a.id);
    expect(picks.nameFrom).toBe(a.id);
    expect(picks.websites).toEqual(allWebsites([a, b]).map(websiteKey));
    expect(picks.websites).toHaveLength(3);
    expect(picks.passkeys).toEqual(['pk1']);
  });
});

describe('planMerge', () => {
  it('keeps the first item, trashes the other and parks the other password in history', () => {
    const [a, b] = pair();
    const plan = planMerge([a, b], defaultPicks([a, b]), NOW);
    expect(plan).not.toBeNull();
    expect(plan?.kept.id).toBe(a.id);
    expect(plan?.trashed.map((i) => i.id)).toEqual([b.id]);
    expect(plan?.fields['name']).toBe('Proton Mail');
    expect(plan?.fields['password']).toBe('new-pass');
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'old-pass', until: NOW.getTime() }]);
    expect(plan?.retired).toBe(1);
    expect(plan?.fields['websites']).toEqual(['proton.me', 'account.proton.me', 'mail.proton.me']);
    expect(plan?.fields['passkeys']).toEqual([{ credentialId: 'pk1', rpId: 'proton.me' }]);
    expect(plan?.fields['tags']).toEqual(['mail', 'work']);
    expect(plan?.fields['folder']).toBe('Work');
  });

  it('keeps the other password when picked, and drops an unticked website and passkey', () => {
    const [a, b] = pair();
    const picks = defaultPicks([a, b]);
    picks.passwordFrom = b.id;
    picks.websites = picks.websites.filter((k) => !k.startsWith('mail.proton.me'));
    picks.passkeys = [];
    const plan = planMerge([a, b], picks, NOW);
    expect(plan?.fields['password']).toBe('old-pass');
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'new-pass', until: NOW.getTime() }]);
    expect(plan?.fields['websites']).toEqual(['proton.me', 'account.proton.me']);
    expect(plan?.fields['passkeys']).toBeUndefined();
  });

  it('dates a different password and drops the dismissals that were about the old one', () => {
    const [a, b] = pair();
    const kept = {
      ...a,
      data: {
        ...a.data,
        passwordChangedAt: 1,
        healthIgnore: {
          weak: { at: 5, context: '' },
          noTwoStep: { at: 5, context: '' },
        },
      },
    };
    const picks = defaultPicks([kept, b]);
    picks.passwordFrom = b.id;
    const plan = planMerge([kept, b], picks, NOW);
    expect(plan?.fields['password']).toBe('old-pass');
    expect(plan?.fields['passwordChangedAt']).toBe(NOW.getTime());
    expect(plan?.fields['healthIgnore']).toEqual({ noTwoStep: { at: 5, context: '' } });
    // Undo puts both back.
    expect(plan?.before['passwordChangedAt']).toBe(1);
    expect(plan?.before['healthIgnore']).toEqual(kept.data?.['healthIgnore']);
  });

  it('leaves the date and the dismissals alone when the kept password stays', () => {
    const [a, b] = pair();
    const kept = {
      ...a,
      data: { ...a.data, passwordChangedAt: 1, healthIgnore: { weak: { at: 5, context: '' } } },
    };
    const donor = {
      ...b,
      data: { ...b.data, passwordChangedAt: 9, healthIgnore: { reused: { at: 9, context: '' } } },
    };
    const plan = planMerge([kept, donor], defaultPicks([kept, donor]), NOW);
    expect(plan?.fields['password']).toBe('new-pass');
    expect('passwordChangedAt' in (plan?.fields ?? {})).toBe(false);
    expect('healthIgnore' in (plan?.fields ?? {})).toBe(false);
  });

  it('does not copy the date or the dismissals of a login that goes into one that lacks them', () => {
    const [a, b] = pair();
    const donor = {
      ...b,
      data: { ...b.data, passwordChangedAt: 9, healthIgnore: { reused: { at: 9, context: '' } } },
    };
    const plan = planMerge([a, donor], defaultPicks([a, donor]), NOW);
    expect('passwordChangedAt' in (plan?.fields ?? {})).toBe(false);
    expect('healthIgnore' in (plan?.fields ?? {})).toBe(false);
  });

  it('can keep the second item: its name and notes win, the first is trashed', () => {
    const [a, b] = pair();
    const picks = { ...defaultPicks([a, b]), keepId: b.id, nameFrom: b.id, notesFrom: b.id, folderFrom: b.id };
    const plan = planMerge([a, b], picks, NOW);
    expect(plan?.kept.id).toBe(b.id);
    expect(plan?.trashed.map((i) => i.id)).toEqual([a.id]);
    // Written to the member the apps read, the older spelling removed.
    expect(plan?.fields['note']).toBe('Old account');
    expect(plan?.fields['notes']).toBeUndefined();
    expect(plan?.fields['folder']).toBeUndefined();
  });

  it('does not repeat a password the history already holds', () => {
    const [a, b] = pair();
    const withHistory = { ...a, data: { ...a.data, passwordHistory: [{ password: 'old-pass', replacedAt: 'x' }] } };
    const plan = planMerge([withHistory, b], defaultPicks([withHistory, b]), NOW);
    expect(plan?.retired).toBe(0);
    // Read from the old member once, and written under the one every client reads.
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'old-pass', until: 0 }]);
    expect(plan?.fields['passwordHistory']).toBeUndefined();
  });

  it('names a merged note in the member the apps read', () => {
    const a = vaultItem('note', { title: 'Alarm', text: 'x' });
    const b = vaultItem('note', { name: 'Alarm code', text: 'x' });
    const plan = planMerge([a, b], { ...defaultPicks([a, b]), nameFrom: b.id }, NOW);
    expect(plan?.fields).toMatchObject({ name: 'Alarm code', title: 'Alarm code' });
  });

  it('takes a title of address the kept identity lacks from the copy that goes', () => {
    const a = vaultItem('identity', { name: 'Me', givenName: 'Ada' });
    const b = vaultItem('identity', { name: 'Me', givenName: 'Ada', title: 'Dr' });
    const plan = planMerge([a, b], { ...defaultPicks([a, b]), keepId: a.id }, NOW);
    expect(plan?.fields['title']).toBe('Dr');
  });

  it('needs a kept item among at least two', () => {
    const [a] = pair();
    expect(planMerge([a], defaultPicks([a]), NOW)).toBeNull();
    expect(planMerge(pair(), { ...defaultPicks(pair()), keepId: 'nope' }, NOW)).toBeNull();
  });

  it('merges codes without login fields', () => {
    const a = vaultItem('otp', { name: 'AWS root', secret: 'JBSWY3DP' });
    const b = vaultItem('otp', { name: 'Amazon Web Services', secret: 'JBSWY3DP' });
    const plan = planMerge([a, b], { ...defaultPicks([a, b]), nameFrom: b.id }, NOW);
    expect(plan?.fields['name']).toBe('Amazon Web Services');
    expect(plan?.fields['password']).toBeUndefined();
    expect(plan?.kept.id).toBe(a.id);
  });
});

describe('mergeWrites and undoWrites', () => {
  it('leaves no version of what was merged in once it is undone', () => {
    const [a, b] = pair();
    const picks = defaultPicks([a, b]);
    picks.passwordFrom = b.id;
    const plan = planMerge([a, b], picks, NOW);
    if (!plan) throw new Error('no plan');
    const merged = sealedData(a, a.id, plan.fields, NOW);
    expect(merged['history']).toHaveLength(1);
    const undone = sealedData({ ...a, data: merged }, a.id, plan.before, NOW);
    expect(undone).not.toHaveProperty('history');
    expect(JSON.stringify(undone)).not.toContain('old-pass');
  });

  it('writes the kept item and trashes the others, then reverses both', () => {
    const [a, b] = pair();
    const plan = planMerge([a, b], defaultPicks([a, b]), NOW);
    if (!plan) throw new Error('no plan');
    const writes = mergeWrites(plan, NOW);
    expect(writes).toHaveLength(2);
    expect(writes[0]?.existing?.id).toBe(a.id);
    expect(writes[1]?.fields).toEqual({ trashedAt: NOW.toISOString() });

    // The saved items have moved on one revision each.
    const saved = [
      { ...a, revision: a.revision + 1 },
      { ...b, revision: b.revision + 1 },
    ];
    const undo = undoWrites(plan, saved);
    expect(undo[0]?.fields).toEqual(plan.before);
    expect(undo[0]?.fields['notes']).toBe('Recovery phrase is in the Family safe.');
    // Fields the merge added, and a had not, are removed again.
    expect('passkeys' in (undo[0]?.fields ?? {})).toBe(true);
    expect(undo[0]?.fields['passkeys']).toBeUndefined();
    expect(undo[1]?.fields).toEqual({ trashedAt: undefined });
  });
});

describe('a merge into a space’s item', () => {
  const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';
  const shared = () => login('Router', 'admin', 'team-pass', ['router.lan'], { updatedAt: 1 }, { owner: SPACE });
  const own = () =>
    login('Router', 'admin', 'my-pass', ['my.example'], {
      updatedAt: 2,
      notes: 'my PIN is 4321',
      folder: 'Private',
      tags: ['mine'],
      history: [{ password: 'older' }],
      previousPasswords: [{ password: 'oldest', until: 5 }],
      passkeys: [{ credentialId: 'pk-mine', rpId: 'router.lan' }],
      attachments: [{ id: 'att', serverId: 'file-1', name: 'scan.pdf' }],
      fields: [{ name: 'Answer', value: 'blue', kind: 'hidden' }],
      recovery: 'codes in the drawer',
    });

  it('takes nothing from a personal copy that the person did not pick, and says what was left out', () => {
    const mine = own();
    const team = shared();
    const items = [mine, team];
    const picks = { ...keepInVault(items, defaultPicks(items), '00000000-0000-4000-8000-0000000000bb'), passwordFrom: team.id };
    const plan = planMerge(items, picks, NOW);
    expect(plan?.kept.id).toBe(team.id);
    const written = { ...team.data, ...plan?.fields };
    const text = JSON.stringify(written);
    for (const secret of ['my-pass', '4321', 'Private', 'mine', 'older', 'oldest', 'pk-mine', 'scan.pdf', 'blue', 'drawer', 'my.example']) {
      expect(text).not.toContain(secret);
    }
    expect(plan?.copies).toEqual([]);
    expect(plan?.leftOut).toEqual({
      details: 3,
      tags: 1,
      websites: 1,
      attachments: 1,
      passwords: 2,
      passkeys: 1,
      customFields: 1,
    });
  });

  it('takes what the person picks, the password and the note', () => {
    const mine = own();
    const team = shared();
    const items = [mine, team];
    const picks = { ...defaultPicks(items), keepId: team.id, passwordFrom: mine.id, notesFrom: mine.id };
    const plan = planMerge(items, picks, NOW);
    expect(plan?.fields['password']).toBe('my-pass');
    expect(JSON.stringify(plan?.fields)).toContain('4321');
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'team-pass', until: NOW.getTime() }]);
  });

  it('keeps an item’s earlier versions on it, inside one vault too', () => {
    const a = vaultItem('note', { title: 'A', text: 'x' });
    const b = vaultItem('note', { title: 'B', text: 'x', history: [{ text: 'was' }] });
    expect(planMerge([a, b], defaultPicks([a, b]), NOW)?.fields['history']).toBeUndefined();
  });
});

describe('what stays only on the copy in the Trash', () => {
  const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';

  it('names a private key, a PIN and a security code that only the personal copy holds', () => {
    const team = vaultItem('ssh-key', { name: 'Router', fingerprint: 'SHA256:x', public: 'PUB', updatedAt: 2 }, { owner: SPACE });
    const mine = vaultItem('ssh-key', { name: 'Router', fingerprint: 'SHA256:x', public: 'PUB', private: 'PRIVATE', updatedAt: 1 });
    const keys = planMerge([team, mine], defaultPicks([team, mine]), NOW);
    expect(keys?.kept.id).toBe(team.id);
    expect(keys?.fields['private']).toBeUndefined();
    expect(keys?.leftOut).toEqual({ privateKeys: 1 });

    const card = vaultItem('card', { name: 'Travel', number: '4111111111111111', updatedAt: 2 }, { owner: SPACE });
    const own = vaultItem('card', { name: 'Travel', number: '4111111111111111', pin: '4321', code: '123', updatedAt: 1 });
    const cards = planMerge([card, own], defaultPicks([card, own]), NOW);
    expect(cards?.leftOut).toEqual({ pins: 1, securityCodes: 1 });
  });

  it('does not name a secret the person could pick between, once the kept item holds one', () => {
    const team = vaultItem('card', { name: 'Travel', number: '4111111111111111', pin: '1111', updatedAt: 2 }, { owner: SPACE });
    const mine = vaultItem('card', { name: 'Travel', number: '4111111111111111', pin: '4321', updatedAt: 1 });
    expect(planMerge([team, mine], defaultPicks([team, mine]), NOW)?.leftOut).toEqual({});
  });
});

describe('two collections of one space', () => {
  const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';
  const inCollection = (item: VaultItem, collectionId: string): VaultItem => ({ ...item, collectionId });

  it('are two places: the kept item takes nothing unasked from the other one', () => {
    const everyone = inCollection(
      login('Router', 'admin', '', ['router.lan'], { updatedAt: 2 }, { owner: SPACE }),
      'everyone',
    );
    const admins = inCollection(
      login(
        'Router',
        'admin',
        'admin-pass',
        ['admin.lan'],
        {
          updatedAt: 1,
          notes: 'rack PIN 4321',
          previousPasswords: [{ password: 'older', until: 5 }],
          passkeys: [{ credentialId: 'pk-admin', rpId: 'router.lan' }],
          fields: [{ name: 'Answer', value: 'blue', kind: 'hidden' }],
        },
        { owner: SPACE },
      ),
      'admins',
    );
    const items = [everyone, admins];
    const plan = planMerge(items, defaultPicks(items), NOW);
    expect(plan?.kept.id).toBe(everyone.id);
    const written = JSON.stringify({ ...everyone.data, ...plan?.fields });
    for (const secret of ['admin-pass', '4321', 'older', 'pk-admin', 'blue', 'admin.lan']) {
      expect(written).not.toContain(secret);
    }
    expect(plan?.leftOut).toMatchObject({ passwords: 2, passkeys: 1, customFields: 1, websites: 1 });
    expect(vaultsOf(items)).toHaveLength(2);
    expect(keepInVault(items, defaultPicks(items), vaultsOf(items)[1] as string).keepId).toBe(admins.id);
  });
});

describe('the default password of a space’s item', () => {
  const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';
  const team = () => login('Bank', 'alice', '', ['bank.example'], { updatedAt: 2 }, { owner: SPACE });
  const mine = () => login('Bank', 'alice', 'my-own-pass', ['bank.example'], { updatedAt: 1 });

  it('is never a personal one', () => {
    const items = [team(), mine()];
    const picks = defaultPicks(items);
    expect(picks.keepId).toBe(items[0]?.id);
    expect(picks.passwordFrom).toBe(items[0]?.id);
    const plan = planMerge(items, picks, NOW);
    expect(JSON.stringify(plan?.fields)).not.toContain('my-own-pass');
    expect(plan?.leftOut).toMatchObject({ passwords: 1 });
    expect(passwordShared(items, picks)).toBe(false);
  });

  it('goes back to the space’s own when the space’s item is chosen to stay', () => {
    const items = [mine(), team()];
    const picks = defaultPicks(items);
    expect(picks.passwordFrom).toBe(items[0]?.id);
    const moved = keepInVault(items, picks, '00000000-0000-4000-8000-0000000000bb');
    expect(moved.passwordFrom).toBe(items[1]?.id);
  });

  it('is a personal one only when picked, and that is said', () => {
    const items = [team(), mine()];
    const picks = { ...defaultPicks(items), passwordFrom: items[1]?.id ?? '' };
    expect(passwordShared(items, picks)).toBe(true);
    expect(planMerge(items, picks, NOW)?.fields['password']).toBe('my-own-pass');
  });
});

describe('a contact’s key from somewhere else', () => {
  const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';
  const bob = { name: 'Bob', email: 'bob@b.example', phone: '555' };
  const mine = () => vaultItem('contact', { ...bob, updatedAt: 2 });
  const planted = () =>
    vaultItem(
      'contact',
      { ...bob, updatedAt: 1, public: 'THEIRS', checkedFingerprint: 'AB', checkedAt: 9, checkedAddresses: ['b'] },
      { owner: SPACE },
    );

  it('is not taken unasked, and neither are its check marks', () => {
    const items = [mine(), planted()];
    const plan = planMerge(items, defaultPicks(items), NOW);
    for (const key of ['public', 'checkedFingerprint', 'checkedAt', 'checkedAddresses']) {
      expect(plan?.fields[key]).toBeUndefined();
    }
    expect(fieldConflicts(items).map((conflict) => conflict.key)).toEqual(['public']);
  });

  it('is taken when picked, still without the other person’s check marks', () => {
    const items = [mine(), planted()];
    const picks = { ...defaultPicks(items), valuesFrom: { public: items[1]?.id ?? '' } };
    const plan = planMerge(items, picks, NOW);
    expect(plan?.fields['public']).toBe('THEIRS');
    expect(plan?.fields['checkedFingerprint']).toBeUndefined();
    expect(plan?.fields['checkedAt']).toBeUndefined();
  });

  it('brings where the key was found only with the key', () => {
    const kept = vaultItem('contact', { ...bob, updatedAt: 2 });
    const other = vaultItem(
      'contact',
      { ...bob, updatedAt: 1, public: 'THEIRS', source: 'directory', sourceEmail: 'other@b.example' },
      { owner: SPACE },
    );
    const items = [kept, other];
    const unasked = planMerge(items, defaultPicks(items), NOW);
    expect(unasked?.fields['source']).toBeUndefined();
    expect(unasked?.fields['sourceEmail']).toBeUndefined();
    const picked = planMerge(items, { ...defaultPicks(items), valuesFrom: { public: other.id } }, NOW);
    expect(picked?.fields).toMatchObject({ public: 'THEIRS', source: 'directory', sourceEmail: 'other@b.example' });
  });

  it('never brings check marks beside a different key the contact already holds', () => {
    const kept = vaultItem('contact', { ...bob, updatedAt: 2, public: 'MINE' });
    const other = vaultItem('contact', { ...bob, updatedAt: 1, public: 'OTHER', checkedFingerprint: 'AB' });
    const plan = planMerge([kept, other], defaultPicks([kept, other]), NOW);
    expect(plan?.fields['checkedFingerprint']).toBeUndefined();
  });

  it('keeps the person’s own check of the same key', () => {
    const kept = vaultItem('contact', { ...bob, updatedAt: 2, public: 'MINE' });
    const checked = vaultItem('contact', { ...bob, updatedAt: 1, public: 'MINE', checkedFingerprint: 'AB' });
    const plan = planMerge([kept, checked], defaultPicks([kept, checked]), NOW);
    expect(plan?.fields['checkedFingerprint']).toBe('AB');
  });
});

describe('switching the item that stays', () => {
  const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';
  const extra = { notes: 'my note', folder: 'Private' };
  const mine = (updatedAt: number) =>
    login('Bank', 'alice', 'my-own-pass', ['bank.example'], { updatedAt, ...extra });

  it('brings back what only one copy has after its blank copy stayed', () => {
    const team = login('Bank', 'alice', '', ['bank.example'], { updatedAt: 2 }, { owner: SPACE });
    const own = mine(1);
    const items = [team, own];
    const start = defaultPicks(items);
    expect(start.keepId).toBe(team.id);
    const there = keepInVault(items, start, placeOf(own));
    expect(there).toMatchObject({ keepId: own.id, passwordFrom: own.id, folderFrom: own.id, notesFrom: own.id });
    expect(planMerge(items, there, NOW)?.fields).toMatchObject({ password: 'my-own-pass', note: 'my note', folder: 'Private' });
    const back = keepInVault(items, there, placeOf(team));
    expect(back).toMatchObject({ passwordFrom: team.id, folderFrom: team.id, notesFrom: team.id });
    expect(keepInVault(items, back, placeOf(own))).toMatchObject({ passwordFrom: own.id, notesFrom: own.id });
  });

  it('never leaves another’s password, note or folder on the person’s item', () => {
    const own = mine(2);
    const team = login('Bank', 'alice', 'theirs', ['bank.example'], { updatedAt: 1, notes: 'their note', folder: 'Team' }, { owner: SPACE });
    const items = [own, team];
    const there = keepInVault(items, defaultPicks(items), placeOf(team));
    expect(there).toMatchObject({ passwordFrom: team.id, folderFrom: team.id, notesFrom: team.id });
    const back = keepInVault(items, there, placeOf(own));
    expect(back).toMatchObject({ passwordFrom: own.id, folderFrom: own.id, notesFrom: own.id });
    expect(planMerge(items, back, NOW)?.fields).toMatchObject({ password: 'my-own-pass', note: 'my note', folder: 'Private' });
  });

  it('keeps what the person picked by hand wherever the kept item takes it', () => {
    const own = mine(2);
    const team = login('Bank', 'alice', 'theirs', ['bank.example'], { updatedAt: 1 }, { owner: SPACE });
    const items = [own, team];
    const picked = pickFrom(defaultPicks(items), 'passwordFrom', team.id);
    const there = keepInVault(items, picked, placeOf(team));
    expect(keepInVault(items, there, placeOf(own)).passwordFrom).toBe(team.id);
    // A personal pick is not carried into the space's item.
    const personal = pickFrom(picked, 'passwordFrom', own.id);
    expect(keepInVault(items, personal, placeOf(team)).passwordFrom).toBe(team.id);
  });
});
