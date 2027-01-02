import { describe, expect, it, vi } from 'vitest';
import { memberView } from './fixtures';
import { memberChoices } from './memberChoice';

describe('what each member is called', () => {
  it('is worked out once for a list, however many are asked for', () => {
    const members = Array.from({ length: 500 }, (_, i) =>
      memberView(`u${i}`, `person${i}@example.co`, { name: 'Same Name' }),
    );
    const t = vi.fn((id: string, values?: Record<string, unknown>) => `${id} ${values?.email ?? ''}`);
    const choose = memberChoices(t, members);
    for (const member of members) choose(member.user);
    for (const member of members) choose(member.user);
    expect(t.mock.calls.length).toBe(members.length);
    expect(choose('u7')).toBe('space.members.choice person7@example.co');
    expect(choose('nobody')).toBe('nobody');
  });
});
