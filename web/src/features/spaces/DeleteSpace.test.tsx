import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { createEraseSpaceApi } from '@/api/eraseSpace';
import { ApiError } from '@/api/errors';
import { I18nProvider } from '@/i18n';
import { encodeB64 } from '@/lib/b64url';
import { renderWithIntl } from '@/test/render';
import { describeDeleteSpaceError } from './DeleteSpace';
import { DeleteSpaceCard, type DeleteSpaceProps } from './DeleteSpaceCard';
import { type DeleteSpaceDeps, confirmsSpace, deleteSpace } from './deleteSpaceModel';
import { SPACE } from './fixtures';

const NAME = 'Example Co';

function card(over: Partial<DeleteSpaceProps> = {}) {
  const props: DeleteSpaceProps = {
    spaceId: SPACE,
    name: NAME,
    email: 'sam@example.org',
    secondStep: false,
    known: true,
    busy: false,
    actions: {
      opened: vi.fn(),
      askProof: vi.fn(async () => true),
      erase: vi.fn(async () => true),
    },
    ...over,
  };
  const view = renderWithIntl(<DeleteSpaceCard {...props} />);
  return { ...view, props };
}

const open = () => userEvent.setup().click(screen.getByRole('button', { name: 'Delete this space' }));
const confirm = () => screen.getByRole('button', { name: 'Delete the space for good' });

describe('DeleteSpaceCard', () => {
  it('says what goes, and stays shut until the name and the password are typed', async () => {
    const { props } = card();
    const user = userEvent.setup();
    await open();
    expect(screen.getByText(/deleted for everyone in it, and can't be brought back/)).toBeInTheDocument();
    expect(props.actions.askProof).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText('Your master password'), 'hunter2');
    expect(confirm()).toBeDisabled();
    await user.type(screen.getByLabelText(`Type ${NAME} to confirm`), 'Example');
    expect(confirm()).toBeDisabled();
    await user.type(screen.getByLabelText(`Type ${NAME} to confirm`), ' Co ');
    expect(confirm()).toBeEnabled();
    await user.click(confirm());
    expect(props.actions.erase).toHaveBeenCalledWith('Example Co ', 'hunter2', undefined);
  });

  it('asks the mailed code beside the password when a second step is on', async () => {
    const { props } = card({ secondStep: true });
    const user = userEvent.setup();
    await open();
    expect(props.actions.askProof).toHaveBeenCalledOnce();
    await user.type(screen.getByLabelText(`Type ${NAME} to confirm`), NAME);
    await user.type(screen.getByLabelText('Your master password'), 'hunter2');
    expect(confirm()).toBeDisabled();
    await user.type(screen.getByLabelText('The code from the email'), '123456');
    await user.click(confirm());
    expect(props.actions.erase).toHaveBeenCalledWith(NAME, 'hunter2', '123456');
  });

  it('mails and asks nothing before it is known how the account proves itself', async () => {
    const { props, rerender } = card({ secondStep: true, known: false });
    await open();
    expect(props.actions.askProof).not.toHaveBeenCalled();
    expect(screen.queryByLabelText('Your master password')).not.toBeInTheDocument();
    expect(confirm()).toBeDisabled();
    // It has no password: a key proves it, and no code is mailed.
    rerender(<I18nProvider><DeleteSpaceCard {...props} known passwordless="key" /></I18nProvider>);
    expect(props.actions.askProof).not.toHaveBeenCalled();
    rerender(<I18nProvider><DeleteSpaceCard {...props} known /></I18nProvider>);
    expect(props.actions.askProof).toHaveBeenCalledOnce();
  });

  it('asks for the start of the id where the name can’t be read', async () => {
    const { props } = card({ name: null, passwordless: 'sso' });
    const user = userEvent.setup();
    await open();
    expect(screen.queryByLabelText('Your master password')).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("The name can't be read here. Type 10000000 to confirm"), '1000000');
    expect(confirm()).toBeDisabled();
    await user.type(screen.getByLabelText("The name can't be read here. Type 10000000 to confirm"), '0');
    await user.click(confirm());
    expect(props.actions.erase).toHaveBeenCalledWith('10000000', '', undefined);
  });

  it('keeps the typed name after a failure and says why', async () => {
    const { props } = card({ error: { id: 'error.homeOnly' } });
    vi.mocked(props.actions.erase).mockResolvedValue(false);
    const user = userEvent.setup();
    await open();
    await user.type(screen.getByLabelText(`Type ${NAME} to confirm`), NAME);
    await user.type(screen.getByLabelText('Your master password'), 'hunter2');
    await user.click(confirm());
    expect(screen.getByLabelText(`Type ${NAME} to confirm`)).toHaveValue(NAME);
    expect(screen.getByRole('alert')).toHaveTextContent('Only the home server can make this change.');
  });
});

function deps(over: Partial<DeleteSpaceDeps['api']> = {}) {
  const erase = vi.fn(async () => undefined);
  const wiring: DeleteSpaceDeps = {
    api: {
      erase,
      prelogin: vi.fn(async () => ({
        salt: encodeB64(new Uint8Array(16)),
        memoryKib: 1,
        iterations: 1,
        parallelism: 1,
      })) as never,
      opaqueStart: vi.fn(async () => ({ response: encodeB64(new Uint8Array(4)), loginState: 'state' })) as never,
      ...over,
    },
    crypto: {
      masterKey: vi.fn(async () => new Uint8Array(4)),
      opaqueLoginStart: vi.fn(async () => ({ request: new Uint8Array(4), state: new Uint8Array(4) })),
      opaqueLoginFinish: vi.fn(async () => ({
        finalization: new Uint8Array([1, 2, 3]),
        exportKey: new Uint8Array(4),
      })),
      release: vi.fn(async () => undefined),
    } as never,
  };
  return { wiring, erase };
}

const base = {
  spaceId: SPACE,
  name: NAME,
  typed: NAME,
  email: 'sam@example.org',
  password: 'hunter2',
  secondStep: false,
};
const PASSWORD = { loginState: 'state', finalization: encodeB64(new Uint8Array([1, 2, 3])) };

describe('deleting a space', () => {
  it('compares the name trimmed, and the id in any case', () => {
    expect(confirmsSpace(' Example Co ', 'Example Co  ', SPACE)).toBe(true);
    expect(confirmsSpace('example co', NAME, SPACE)).toBe(false);
    expect(confirmsSpace('ABCDEF01', null, 'abcdef01-0000-4000-8000-000000000000')).toBe(true);
    expect(confirmsSpace('', null, SPACE)).toBe(false);
  });

  it('proves the password, with the second step’s proof only where one is on', async () => {
    const { wiring, erase } = deps();
    expect(await deleteSpace(wiring, base)).toBe(true);
    expect(erase).toHaveBeenLastCalledWith(SPACE, PASSWORD, undefined);
    expect(await deleteSpace(wiring, { ...base, secondStep: true, proof: ' 123456 ' })).toBe(true);
    expect(erase).toHaveBeenLastCalledWith(SPACE, PASSWORD, '123456');
  });

  it('asks nothing of the server without the name, the password or the proof', async () => {
    const { wiring, erase } = deps();
    expect(await deleteSpace(wiring, { ...base, typed: 'x' })).toBe(false);
    expect(await deleteSpace(wiring, { ...base, password: '' })).toBe(false);
    expect(await deleteSpace(wiring, { ...base, secondStep: true, proof: ' ' })).toBe(false);
    expect(await deleteSpace(wiring, { ...base, password: '', passwordless: 'key' })).toBe(false);
    expect(erase).not.toHaveBeenCalled();
  });

  it('deletes for an account with no password on its key’s answer, or after single sign-on', async () => {
    const { wiring, erase } = deps();
    const answer = { webauthn: { id: 'c' } };
    await deleteSpace(wiring, { ...base, password: '', passwordless: 'key', proof: answer });
    expect(erase).toHaveBeenLastCalledWith(SPACE, undefined, answer);
    await deleteSpace(wiring, { ...base, password: '', passwordless: 'sso' });
    expect(erase).toHaveBeenLastCalledWith(SPACE, undefined, undefined);
    expect(wiring.api.prelogin).not.toHaveBeenCalled();
  });

  it('sends DELETE /kem/v1/spaces/{id} with the password messages, and the proof only when given', async () => {
    const send = vi.fn(async () => undefined);
    const api = createEraseSpaceApi({ send } as never);
    const path = `/kem/v1/spaces/${SPACE}`;
    await api.erase(SPACE, PASSWORD);
    expect(send).toHaveBeenLastCalledWith({ method: 'DELETE', path, body: PASSWORD });
    await api.erase(SPACE, PASSWORD, '123456');
    expect(send).toHaveBeenLastCalledWith({ method: 'DELETE', path, body: { ...PASSWORD, proof: '123456' } });
    await api.erase(SPACE, undefined);
    expect(send).toHaveBeenLastCalledWith({ method: 'DELETE', path, body: {} });
  });

  it('words the refusals', () => {
    const refusal = (status: number, slug: string) =>
      new ApiError(status, { type: `urn:kemlock:problem:${slug}`, title: slug, status });
    expect(describeDeleteSpaceError(refusal(403, 'sign-in-again'))).toEqual({ id: 'space.delete.signInAgain' });
    expect(describeDeleteSpaceError(refusal(404, 'not-found'))).toEqual({ id: 'space.error.gone' });
    expect(describeDeleteSpaceError(refusal(403, 'forbidden'))).toEqual({ id: 'error.forbidden' });
    expect(describeDeleteSpaceError(refusal(409, 'home-only'))).toEqual({ id: 'error.homeOnly' });
    expect(describeDeleteSpaceError(refusal(409, 'home-change-waiting'))).toEqual({ id: 'space.delete.homeWaiting' });
    expect(describeDeleteSpaceError(refusal(403, 'proof-refused'))).toEqual({ id: 'security.proofRefused' });
  });
});
