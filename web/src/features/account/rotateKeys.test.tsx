import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { renderWithIntl } from '@/test/render';
import { RotateKeysCard, type RotateKeysProps } from './RotateKeysCard';

const PIECES = [1, 2, 3].map((n) => `BMCKIT1-NEWKIT22-23${n}-${'ABCD'.repeat(13)}-WXYZ`);

function card(over: Partial<RotateKeysProps> = {}) {
  const props: RotateKeysProps = {
    impact: { contacts: [], passkeys: 0, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: true },
    blocked: null,
    twoStep: false,
    busy: false,
    progress: null,
    done: null,
    actions: {
      start: vi.fn(async () => true),
      askProof: vi.fn(async () => true),
      readdPasskey: vi.fn(async () => true),
      dismiss: vi.fn(),
    },
    ...over,
  };
  renderWithIntl(<RotateKeysCard {...props} />);
  return props;
}

describe('RotateKeysCard', () => {
  it('explains what happens before it asks for anything', async () => {
    card({ impact: { contacts: [], passkeys: 2, emergency: 1, asContact: 2, recovery: 0, hasKit: true, hasPassword: true } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByText(/deletes every copy of the old account key/)).toBeTruthy();
    expect(screen.getByText(/Every other device is signed out/)).toBeTruthy();
    expect(screen.getByText(/2 passkeys that open the vault are asked for/)).toBeTruthy();
    expect(screen.getByText(/1 emergency contact is kept only if you compare/)).toBeTruthy();
    expect(screen.getByText(/keep their own keys/)).toBeTruthy();
    expect(screen.getByText(/2 people named you as their emergency contact/)).toBeTruthy();
    expect(screen.getByLabelText(/Replace my Recovery Kit/)).toBeTruthy();
  });

  it('sends the password and the choice of a new kit, and closes when it is installed', async () => {
    const props = card();
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    await userEvent.type(screen.getByLabelText('Master password'), 'correct horse');
    await userEvent.click(screen.getByLabelText(/Make a new Recovery Kit/));
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key now' }));
    expect(props.actions.start).toHaveBeenCalledWith({ password: 'correct horse', makeKit: false, emergencyKeep: {} });
    expect(screen.queryByLabelText('Master password')).toBeNull();
  });

  it('keeps the form open when the rotation failed, so the password can be fixed', async () => {
    const props = card({
      actions: {
        start: vi.fn(async () => false),
        askProof: vi.fn(async () => true),
        readdPasskey: vi.fn(async () => true),
        dismiss: vi.fn(),
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    await userEvent.type(screen.getByLabelText('Master password'), 'wrong');
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key now' }));
    expect(props.actions.start).toHaveBeenCalled();
    expect(screen.getByLabelText('Master password')).toBeTruthy();
  });

  it('shows a contact that can not be verified, and does not let it be kept', async () => {
    card({
      impact: {
        contacts: [{ id: 'g1', email: 'theo@example.org', bundle: null, fingerprint: null }],
        passkeys: 0,
        emergency: 1,
        asContact: 0,
        recovery: 0,
        hasKit: false,
        hasPassword: true,
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByRole('checkbox', { name: /theo@example.org can't be verified/ })).toBeDisabled();
  });

  const twoContacts = [
    { id: 'g1', email: 'ann@example.org', bundle: 'QUJD', fingerprint: '11111 22222' },
    { id: 'g2', email: 'bo@example.org', bundle: 'REVG', fingerprint: '33333 44444' },
  ];
  const contactImpact = {
    contacts: twoContacts,
    passkeys: 0,
    emergency: 2,
    asContact: 0,
    recovery: 0,
    hasKit: false,
    hasPassword: true,
  };

  /** Every group of so short a fingerprint is asked. */
  async function typeGroups(contact: string, groups: string[]) {
    const scope = within(screen.getByTestId(`contact-${contact}`));
    for (const [at, group] of groups.entries()) {
      await userEvent.type(scope.getByLabelText(`Group ${at + 1}`), group);
    }
  }

  it('keeps a contact only when their hidden groups were typed, and sends that very bundle', async () => {
    const props = card({ impact: contactImpact });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    await userEvent.type(screen.getByLabelText('Master password'), 'pw');
    await typeGroups('g1', ['11111', '22222']);
    await typeGroups('g2', ['33333', '00000']);
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key now' }));
    expect(props.actions.start).toHaveBeenCalledWith({
      password: 'pw',
      makeKit: true,
      emergencyKeep: { g1: 'QUJD' },
    });
  });

  it('does not keep a contact whose keys changed after the comparison', async () => {
    const start = vi.fn(async () => true);
    const actions = { start, askProof: vi.fn(async () => true), readdPasskey: vi.fn(async () => true), dismiss: vi.fn() };
    const props: RotateKeysProps = {
      impact: contactImpact,
      blocked: null,
      twoStep: false,
      busy: false,
      progress: null,
      done: null,
      actions,
    };
    const { rerender } = render(<RotateKeysCard {...props} />, { wrapper: I18nProvider });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    await userEvent.type(screen.getByLabelText('Master password'), 'pw');
    await typeGroups('g1', ['11111', '22222']);

    const swapped = [{ ...twoContacts[0], bundle: 'WFla', fingerprint: '55555 66666' }, twoContacts[1]];
    rerender(<RotateKeysCard {...props} impact={{ ...contactImpact, contacts: swapped as typeof twoContacts }} />);
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key now' }));

    expect(start).toHaveBeenCalledWith({ password: 'pw', makeKit: true, emergencyKeep: {} });
  });

  it('cannot start without the password', async () => {
    card();
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByRole('button', { name: 'Replace vault key now' }).hasAttribute('disabled')).toBe(true);
  });

  it('says why an account in a space is not rotated here, and offers nothing', () => {
    card({ blocked: 'spaces' });
    expect(screen.getByText(/can't move its keys/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Replace vault key' })).toBeNull();
  });

  it('shows progress while it works', async () => {
    card({ progress: { phase: 'items', done: 3, total: 10 } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByRole('status').textContent).toContain('3 of 10');
  });

  it('shows the new Recovery Kit once, and what was removed', async () => {
    const props = card({
      done: {
        fingerprint: '11111 22222',
        kit: { kitId: 'NEWKIT22', pieces: PIECES },
        removed: { passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 0, recovery: 0 },
        passkeys: [{ id: 'p1', name: 'Work laptop' }],
      },
    });
    expect(screen.getByTestId('rotated')).toBeTruthy();
    expect(screen.getByText(/11111 22222/)).toBeTruthy();
    // The button that started it is gone: focus is on what took its place.
    expect(document.activeElement).toHaveTextContent('11111 22222');
    expect(screen.getByText(/1 passkey that opened the vault/)).toBeTruthy();
    expect(screen.getByTestId('rotated-kit-piece-2')).toBeTruthy();
    // The account has a master password, so storing the unlock asks it again.
    const back = screen.getByRole('button', { name: 'Add the unlock of Work laptop back' });
    expect(back).toBeDisabled();
    await userEvent.type(screen.getByLabelText('Your master password, to prove it is you'), 'correct horse');
    await userEvent.click(back);
    expect(props.actions.readdPasskey).toHaveBeenCalledWith('p1', { masterPassword: 'correct horse' });
    expect(await screen.findByText('Opens the vault')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'I have saved it' }));
    expect(props.actions.dismiss).toHaveBeenCalled();
  });

  it('asks a code of the second step, not the password, to add an unlock back where one is on', async () => {
    const props = card({
      twoStep: true,
      done: {
        fingerprint: '11111 22222',
        kit: null,
        removed: { passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 0, recovery: 0 },
        passkeys: [{ id: 'p1', name: 'Work laptop' }],
      },
    });
    expect(screen.queryByLabelText('Your master password, to prove it is you')).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText('The code from the email'), '731904');
    await userEvent.click(screen.getByRole('button', { name: 'Add the unlock of Work laptop back' }));
    expect(props.actions.readdPasskey).toHaveBeenCalledWith('p1', '731904');
  });

  it('asks for no proof to add an unlock back where the account has no password and no second step', async () => {
    const props = card({
      impact: { contacts: [], passkeys: 1, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: false },
      done: {
        fingerprint: '11111 22222',
        kit: null,
        removed: { passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 0, recovery: 0 },
        passkeys: [{ id: 'p1', name: 'Work laptop' }],
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Add the unlock of Work laptop back' }));
    expect(props.actions.readdPasskey).toHaveBeenCalledWith('p1', undefined);
  });

  it('asks for no second step on the form, and says when it will', async () => {
    const props = card({ twoStep: true });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    await userEvent.click(screen.getByLabelText('Make a new Recovery Kit'));
    expect(props.actions.askProof).not.toHaveBeenCalled();
    expect(screen.queryByLabelText('The code from the email')).toBeNull();
    expect(screen.getByText(/right before the keys are replaced/)).toBeTruthy();
  });

  it('asks the proof and the new count again after a try that changed nothing, with no kit', async () => {
    const confirmKit = vi.fn(() => true);
    const cancelKit = vi.fn();
    card({
      twoStep: true,
      actions: {
        start: vi.fn(async () => false),
        confirmKit,
        cancelKit,
        askProof: vi.fn(async () => true),
        readdPasskey: vi.fn(async () => true),
        dismiss: vi.fn(),
      },
      confirming: { pieces: [], askProof: true, conflicts: 3, refused: { id: 'security.rotate.error.proofRefused' } },
    });
    expect(screen.getByText(/The proof was not accepted/)).toBeTruthy();
    const again = screen.getByRole('button', { name: 'Try again' });
    await userEvent.type(screen.getByLabelText('The code from the email'), '123456');
    expect(again).toBeDisabled();
    await userEvent.click(screen.getByLabelText(/3 items have two versions waiting/));
    await userEvent.click(again);
    expect(confirmKit).toHaveBeenCalledWith('', '123456', 3);
    await userEvent.click(screen.getByRole('button', { name: 'Stop and change nothing' }));
    expect(cancelKit).toHaveBeenCalled();
  });
});

describe('RotateKeysCard with a new Recovery Kit', () => {
  it('asks for the second step on the kit\'s screen, not before it', async () => {
    const confirmKit = vi.fn(() => true);
    const start = vi.fn(async () => false);
    const actions = { start, confirmKit, askProof: vi.fn(async () => true), readdPasskey: vi.fn(async () => true), dismiss: vi.fn() };
    card({ twoStep: true, actions, confirming: { pieces: PIECES, askProof: true } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(actions.askProof).not.toHaveBeenCalled();
    expect(screen.getByText(/asked to prove it is you/)).toBeTruthy();
    const [, onKit] = screen.getAllByRole('button', { name: 'Replace vault key now' });
    // Pasted: typed, its eighty keys drew the card eighty times, which alone neared the time limit
    // on a loaded machine.
    await userEvent.click(screen.getByLabelText('Type any one piece to show you kept it'));
    await userEvent.paste(PIECES[0] as string);
    expect(onKit?.hasAttribute('disabled')).toBe(true);
    await userEvent.type(screen.getByLabelText('The code from the email'), '123456');
    await userEvent.click(onKit as HTMLElement);
    expect(confirmKit).toHaveBeenCalledWith(PIECES[0], '123456');
  });

  it('says to throw the new pieces away when the rotation ended without them', () => {
    card({ kitUnused: true });
    expect(screen.getByText(/open nothing: throw them away/)).toBeTruthy();
  });
});

describe('RotateKeysCard for an account with no password', () => {
  const noPassword = { contacts: [], passkeys: 0, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: false };

  it('asks for no password, makes a new kit whatever is ticked, and needs a passkey to be touched', async () => {
    const keyProof = vi.fn(async () => ({ webauthn: { id: 'AAAA' } }));
    const props = card({ impact: noPassword, keyProof: keyProof as never });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.queryByLabelText('Master password')).toBeNull();
    const box = screen.getByLabelText(/Make a new Recovery Kit/) as HTMLInputElement;
    expect(box.checked).toBe(true);
    expect(box.disabled).toBe(true);
    expect(screen.getByText(/Touch a passkey or security key/)).toBeTruthy();
    // The key is touched right before the install, so the form itself can be sent.
    expect(screen.getByRole('button', { name: 'Replace vault key now' }).hasAttribute('disabled')).toBe(false);
    expect(props.actions.start).not.toHaveBeenCalled();
    // And no mailed code is asked for: there is no code to type.
    expect(props.actions.askProof).not.toHaveBeenCalled();
  });

  it('says to add a passkey first when the browser has none to offer', async () => {
    card({ impact: noPassword });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByText(/Add a passkey or security key first/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Replace vault key now' }).hasAttribute('disabled')).toBe(true);
  });

  it('shows the kit and a warning when this browser could not finish after the server had the keys', () => {
    card({
      done: {
        fingerprint: '',
        failed: true,
        kit: { kitId: 'NEWKIT22', pieces: PIECES },
        removed: { passkeys: [], emergency: 0, recovery: 0 },
        passkeys: [],
      },
    });
    expect(screen.getByText(/could not finish/)).toBeTruthy();
    expect(screen.getByTestId('rotated-kit-piece-1')).toBeTruthy();
  });
});

describe('shared spaces, servers and a new Secret Key', () => {
  const impact = { contacts: [], passkeys: 0, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: true };
  const KEY = ['KL2', ...Array<string>(10).fill('00000'), '00002'].join('-');

  it('says what moves and which servers hold old copies, and waits for conflicts to be settled', async () => {
    const props = card({ impact: { ...impact, spaces: 2, conflicts: 1, replicas: ['https://copy.example.org'] } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByText(/2 shared spaces move/)).toBeTruthy();
    expect(screen.getByText('copy.example.org', { exact: false })).toBeTruthy();
    await userEvent.type(screen.getByLabelText('Master password'), 'pw');
    expect(screen.getByRole('button', { name: 'Replace vault key now' })).toBeDisabled();
    await userEvent.click(screen.getByLabelText(/two versions waiting/));
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key now' }));
    expect(props.actions.start).toHaveBeenCalledWith(expect.objectContaining({ dropConflicts: 1 }));
  });

  const withSheet = (over: Partial<RotateKeysProps> = {}) => {
    const start = vi.fn(async () => true);
    card({
      email: 'sam@example.org',
      impact: { ...impact, offersNewKey: true },
      actions: {
        start,
        askProof: vi.fn(async () => true),
        readdPasskey: vi.fn(async () => true),
        dismiss: vi.fn(),
        newSecretKey: vi.fn(async () => KEY),
      },
      ...over,
    });
    return start;
  };

  it('makes a new Secret Key unless told not to, and takes it only once its last group is typed', async () => {
    const start = withSheet();
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByLabelText('Also make a new Secret Key')).toBeChecked();
    await userEvent.type(screen.getByLabelText('Master password'), 'pw');
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key now' }));
    expect((await screen.findByTestId('secret-key')).textContent).toBe(KEY);
    expect(screen.queryByRole('button', { name: 'Replace vault key now' })).toBeNull();
    expect(start).not.toHaveBeenCalled();
    await userEvent.type(screen.getByRole('textbox'), '00002');
    await userEvent.click(screen.getByRole('button', { name: 'I saved the new sheet' }));
    expect(start).toHaveBeenCalledWith(expect.objectContaining({ password: 'pw', newSecretKey: KEY }));
  });

  it('says what keeping the Secret Key means, and does not allow it once a copy may be out', async () => {
    const start = withSheet();
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    await userEvent.click(screen.getByLabelText('Also make a new Secret Key'));
    expect(screen.getByText(/can still read your Secret Key/)).toBeTruthy();
    await userEvent.click(screen.getByLabelText(/Somebody may have a copy/));
    expect(screen.getByLabelText('Also make a new Secret Key')).toBeChecked();
    expect(screen.getByLabelText('Also make a new Secret Key')).toBeDisabled();
    expect(start).not.toHaveBeenCalled();
  });

  it('fixes the new Secret Key where an old passkey copy exists or the key was to be replaced', async () => {
    withSheet({ impact: { ...impact, offersNewKey: true, oldPasskeyCopy: true } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByLabelText(/Somebody may have a copy/)).toBeDisabled();
    expect(screen.getByLabelText('Also make a new Secret Key')).toBeDisabled();
  });

  it('offers the replacement once a Secret Key was added', async () => {
    card({ keyAdded: true });
    expect(screen.getByText(/You added a Secret Key/)).toBeTruthy();
    const [, offered] = screen.getAllByRole('button', { name: 'Replace vault key' });
    await userEvent.click(offered as HTMLElement);
    expect(screen.getByLabelText('Master password')).toBeTruthy();
  });

  it('offers to finish the shared spaces, and no other replacement meanwhile', async () => {
    const finishSpaces = vi.fn(async () => true);
    card({
      impact,
      toFinish: [{ space: 's1', name: 'Team', status: 'failed' }],
      actions: {
        start: vi.fn(async () => true),
        askProof: vi.fn(async () => true),
        readdPasskey: vi.fn(async () => true),
        dismiss: vi.fn(),
        finishSpaces,
      },
    });
    expect(screen.queryByRole('button', { name: 'Replace vault key' })).toBeNull();
    expect(screen.getByText(/Team: its keys could not be moved/)).toBeTruthy();
    await userEvent.type(screen.getByLabelText('Master password'), 'pw');
    await userEvent.click(screen.getByRole('button', { name: 'Finish shared spaces' }));
    expect(finishSpaces).toHaveBeenCalledWith({ password: 'pw' });
  });

  it('sends the choice to finish anyway with the spaces it was made for, and offers none where a key would be lost', async () => {
    const finishSpaces = vi.fn(async () => false);
    const actions = {
      start: vi.fn(async () => true),
      askProof: vi.fn(async () => true),
      readdPasskey: vi.fn(async () => true),
      dismiss: vi.fn(),
      finishSpaces,
    };
    card({ impact, actions, toFinish: [{ space: 's1', name: 'Team', status: 'failed' }] });
    await userEvent.type(screen.getByLabelText('Master password'), 'pw');
    await userEvent.click(screen.getByLabelText(/Finish anyway/));
    await userEvent.click(screen.getByRole('button', { name: 'Finish shared spaces' }));
    expect(finishSpaces).toHaveBeenCalledWith({ password: 'pw', leaveBehind: ['s1'] });
  });

  it('keeps the old key, with no way around it, while a space would lose a key', () => {
    card({ impact, toFinish: [{ space: 's1', name: 'Team', status: 'check', lost: true }], actions: {
      start: vi.fn(async () => true),
      askProof: vi.fn(async () => true),
      readdPasskey: vi.fn(async () => true),
      dismiss: vi.fn(),
      finishSpaces: vi.fn(async () => false),
    } });
    expect(screen.getByText(/would be lost without it/)).toBeTruthy();
    expect(screen.queryByLabelText(/Finish anyway/)).toBeNull();
  });
});

describe('passkeys that open the vault', () => {
  const impact = { contacts: [], passkeys: 1, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: true };

  it('asks for each passkey once, and goes on without the ones skipped', async () => {
    const touchPasskey = vi.fn(async () => undefined);
    const passkeysDone = vi.fn();
    card({
      impact,
      passkeyStep: { passkeys: [{ id: 'p1', name: 'Work laptop', used: false }] },
      actions: {
        start: vi.fn(async () => true),
        askProof: vi.fn(async () => true),
        readdPasskey: vi.fn(async () => true),
        dismiss: vi.fn(),
        touchPasskey,
        passkeysDone,
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Use the passkey Work laptop' }));
    expect(touchPasskey).toHaveBeenCalledWith('p1');
    await userEvent.click(screen.getByRole('button', { name: 'Continue without the others' }));
    expect(passkeysDone).toHaveBeenCalledWith(true);
  });
});

describe('what the replacement says beforehand', () => {
  const impact = { contacts: [], passkeys: 1, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: true };

  it('says a passkey stops opening the vault where no new copy can be made for it', async () => {
    card({ impact: { ...impact, takesPrfWrap: false } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByText(/1 passkey stops opening the vault/)).toBeTruthy();
    expect(screen.queryByText(/asked for once more/)).toBeNull();
  });

  it('says what changes made on another server could not be kept', async () => {
    card({ impact: { ...impact, notKept: [{ serverId: 's1', address: 'https://b.example', count: 2 }] } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByText(/2 changes made on https:\/\/b\.example could not be kept/)).toBeTruthy();
  });

  it('names a server that has no address as another server', async () => {
    card({ impact: { ...impact, replicas: [''] } });
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(screen.getByText(/another server/)).toBeTruthy();
  });
});

describe('spaces that still need someone once the old keys are gone', () => {
  it('names each, why, and how many items could not be checked', () => {
    card({
      finishedSpaces: [
        { space: 's1', name: 'Team', status: 'check' },
        { space: 's2', name: 'Lab', status: 'renew', items: ['x'], askOwner: true },
      ],
    });
    expect(screen.getByText(/Team: an owner or admin/)).toBeTruthy();
    expect(screen.getByText(/Lab: 1 item in it can't be checked/)).toBeTruthy();
    expect(screen.getByText(/Ask an owner of Lab/)).toBeTruthy();
  });
});

