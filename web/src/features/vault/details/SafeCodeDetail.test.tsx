import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { copyText } from '@/lib/clipboard';
import { renderWithIntl } from '@/test/render';
import type { VaultItem } from '../vault';
import { KindDetails } from './KindDetails';
import type { Rotate } from './SafeCodeDetail';

const forSpace = vi.hoisted(() => vi.fn());
vi.mock('@/api/policies', () => ({ createPoliciesApi: () => ({ forSpace }) }));
vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn(() => Promise.resolve(true)) }));

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';
const QR = 'QR code of the safe code “Family”';

function item(data: Record<string, unknown> = {}, owner = 'user:u1'): VaultItem {
  return {
    id: 'i1',
    owner,
    kind: 'safe-code',
    revision: 1,
    keyVersion: 1,
    data: { name: 'Family', secret: SECRET, period: 300, wordlist: 'eff_en', ...data },
    sizes: { ciphertext: 0, itemKey: 0 },
  };
}

function show(shown: VaultItem, props: { hidden?: boolean; rotate?: Rotate } = {}) {
  renderWithIntl(
    <QueryClientProvider client={new QueryClient()}>
      <KindDetails item={shown} {...props} />
    </QueryClientProvider>,
  );
  return userEvent.setup({ delay: null });
}

const rotator = () => ({ run: vi.fn(() => Promise.resolve()), pending: false });

describe('a safe code', () => {
  beforeEach(() => {
    // The first second of window 5666667 of core's vectors.
    vi.spyOn(Date, 'now').mockReturnValue(1700000100000);
    forSpace.mockReset();
  });
  afterEach(() => vi.restoreAllMocks());

  it('shows the words, the digits, the time left and the code before, and never the secret', async () => {
    const user = show(item());
    expect(await screen.findByText('overwrite · sugar')).toBeInTheDocument();
    expect(screen.getByTestId('safe-digits')).toHaveTextContent('446 085');
    expect(screen.getByRole('timer')).toHaveTextContent('Renews in 5:00 · 5-minute rotation');
    expect(screen.getByTestId('safe-previous')).toHaveTextContent('Just changed · Previous: handclap · deserve (215 502)');
    expect(document.body.textContent).not.toContain(SECRET);
    await user.click(screen.getByRole('button', { name: 'Copy the digits' }));
    expect(copyText).toHaveBeenLastCalledWith('446085', { secret: true });
    await user.click(screen.getByRole('button', { name: 'Copy the words' }));
    expect(copyText).toHaveBeenLastCalledWith('overwrite · sugar', { secret: true });
  });

  it('keeps the words row on the page while the next code is worked out', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(1700000099000);
    show(item());
    const words = await screen.findByText('handclap · deserve');
    vi.spyOn(Date, 'now').mockReturnValue(1700000100000);
    await waitFor(() => expect(words).toHaveTextContent('overwrite · sugar'), { timeout: 3000 });
    expect(screen.getByTestId('safe-words')).toBe(words);
  });

  it('shows the digits only for a word list it does not have', async () => {
    show(item({ wordlist: 'eff_fr' }));
    await waitFor(() => expect(screen.getByTestId('safe-digits')).toHaveTextContent('446 085'));
    expect(screen.queryByTestId('safe-words')).toBeNull();
    expect(screen.getByText("The words of this code can't be shown here. Use the digits.")).toBeInTheDocument();
  });

  it('shows no code for a secret it cannot read', () => {
    show(item({ secret: 'not base32!' }));
    expect(screen.getByText("The secret of this safe code can't be read, so no code is shown.")).toBeInTheDocument();
    expect(screen.queryByTestId('safe-digits')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Share QR code in person' })).toBeNull();
  });

  it('draws the QR code only when asked', async () => {
    const user = show(item());
    expect(screen.queryByRole('img', { name: QR })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Share QR code in person' }));
    expect(screen.getByRole('img', { name: QR })).toBeInTheDocument();
  });

  it('gives neither QR code nor new secret where its space hides secrets', async () => {
    show(item({}, SPACE), { hidden: true, rotate: rotator() });
    expect(await screen.findByText('overwrite · sugar')).toBeInTheDocument();
    expect(
      screen.getByText('This shared space does not allow exporting or sharing its safe code secret.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Share QR code in person' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Rotate secret' })).toBeNull();
  });

  it('gives no QR code where its space forbids export', async () => {
    forSpace.mockResolvedValue({ policies: { disableExport: true } });
    show(item({}, SPACE));
    expect(
      await screen.findByText('This shared space does not allow exporting or sharing its safe code secret.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Share QR code in person' })).toBeNull();
  });

  it("gives no QR code where its space's rule can't be read", async () => {
    forSpace.mockRejectedValue(new Error('offline'));
    show(item({}, SPACE));
    expect(
      await screen.findByText('This shared space does not allow exporting or sharing its safe code secret.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Share QR code in person' })).toBeNull();
  });

  it('offers the QR code in a space that allows export', async () => {
    forSpace.mockResolvedValue({ policies: { disableExport: false } });
    show(item({}, SPACE));
    expect(await screen.findByRole('button', { name: 'Share QR code in person' })).toBeInTheDocument();
  });

  it('asks before it rotates the secret, then offers the new QR code', async () => {
    const rotate = rotator();
    const user = show(item(), { rotate });
    await user.click(screen.getByRole('button', { name: 'Rotate secret' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('will need to scan the new one in person');
    expect(rotate.run).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Rotate now' }));
    expect(rotate.run).toHaveBeenCalledOnce();
    expect(await screen.findByText('Secret rotated.')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: QR })).toBeInTheDocument();
  });

  it('keeps the dialog open when the rotation fails, and forgets why once it closes', async () => {
    const rotate = { run: vi.fn(() => Promise.reject(new Error('refused'))), pending: false };
    const user = show(item(), { rotate });
    await user.click(screen.getByRole('button', { name: 'Rotate secret' }));
    await user.click(screen.getByRole('button', { name: 'Rotate now' }));
    expect(await screen.findByText('Something went wrong. Try again.')).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.queryByText('Secret rotated.')).toBeNull();
    expect(screen.queryByRole('img', { name: QR })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    await user.click(screen.getByRole('button', { name: 'Rotate secret' }));
    expect(screen.getByRole('dialog')).not.toHaveTextContent('Something went wrong');
  });

  it('says when the secret was last replaced', () => {
    show(item({ rotatedAt: Date.UTC(2026, 11, 28, 12) }));
    expect(screen.getByText('Secret last rotated on Dec 28, 2026')).toBeInTheDocument();
  });
});
