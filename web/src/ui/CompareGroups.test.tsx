import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { CompareGroups } from './CompareGroups';

const GROUPS = ['11111', '22222', '33333', '44444', '55555', '66666', '77777', '88888', '99999', '00000', '12345', '67890'];
const FINGERPRINT = GROUPS.join(' ');

const asked = () =>
  screen
    .getAllByLabelText(/^Group \d+$/)
    .map((input) => Number((input as HTMLInputElement).labels?.[0]?.textContent?.replace('Group ', '')));

function compare(fingerprint: string, onMatch = vi.fn()) {
  render(
    <I18nProvider>
      <CompareGroups fingerprint={fingerprint} label="Their keys" onMatch={onMatch} prompt="Type them" wrong="Not those" />
    </I18nProvider>,
  );
  return onMatch;
}

describe('comparing a fingerprint', () => {
  it('hides four groups and reports a match only once all four are typed', async () => {
    const onMatch = compare(FINGERPRINT);
    const picked = asked();
    expect(new Set(picked).size).toBe(4);
    const shown = GROUPS.map((group, i) => (picked.includes(i + 1) ? '•••••' : group)).join(' ');
    expect(screen.getByLabelText('Their keys')).toHaveTextContent(shown);
    const user = userEvent.setup();
    const inputs = screen.getAllByLabelText(/^Group \d+$/);
    for (const i of [0, 1, 2]) {
      await user.type(inputs[i] as HTMLElement, GROUPS[(picked[i] as number) - 1] as string);
    }
    expect(onMatch).toHaveBeenLastCalledWith('');
    await user.type(inputs[3] as HTMLElement, '01010');
    expect(screen.getByText('Not those')).toBeInTheDocument();
    expect(onMatch).toHaveBeenLastCalledWith('');
    await user.clear(inputs[3] as HTMLElement);
    await user.type(inputs[3] as HTMLElement, GROUPS[(picked[3] as number) - 1] as string);
    expect(onMatch).toHaveBeenLastCalledWith(FINGERPRINT);
  });

  it('matches nothing where there are no digits', () => {
    const onMatch = compare('  ');
    expect(onMatch).toHaveBeenLastCalledWith('');
  });
});
