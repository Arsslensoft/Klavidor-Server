import { screen } from '@testing-library/react';
import type userEvent from '@testing-library/user-event';

/** Types the hidden groups of `fingerprint` into the boxes that ask for them (ui/CompareGroups). */
export async function typeGroups(user: ReturnType<typeof userEvent.setup>, fingerprint: string): Promise<void> {
  const groups = fingerprint.split(' ');
  for (const input of screen.getAllByLabelText(/^Group \d+$/)) {
    const n = Number((input as HTMLInputElement).labels?.[0]?.textContent?.replace('Group ', ''));
    await user.type(input, groups[n - 1] ?? '');
  }
}
