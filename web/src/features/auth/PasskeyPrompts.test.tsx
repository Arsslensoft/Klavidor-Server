import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { ComparePrompt } from './PasskeyPrompts';

const FINGERPRINT = '11111 22222 33333 44444 55555 66666';
const NOTHING = 'I have nothing to compare with';

describe('comparing an old copy’s fingerprint', () => {
  it('lets a person with nothing to compare with go on only past the warning', async () => {
    const onAnswer = vi.fn();
    renderWithIntl(<ComparePrompt fingerprint={FINGERPRINT} mayGoWithout onAnswer={onAnswer} />);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: NOTHING }));
    expect(screen.getByText(/could have prepared this copy/)).toBeInTheDocument();
    expect(onAnswer).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Open it without comparing' }));
    expect(onAnswer).toHaveBeenCalledWith('uncompared');
  });

  it('offers no such thing to an account with a master password', () => {
    renderWithIntl(<ComparePrompt fingerprint={FINGERPRINT} onAnswer={vi.fn()} />);
    expect(screen.queryByRole('button', { name: NOTHING })).toBeNull();
  });
});
