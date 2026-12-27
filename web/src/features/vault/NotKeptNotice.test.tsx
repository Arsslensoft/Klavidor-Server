import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { NotKeptView } from './NotKeptNotice';

describe('changes that could not be kept', () => {
  it('says how many and where, naming the items this browser has', () => {
    renderWithIntl(
      <NotKeptView
        lost={[{ serverId: 's1', address: 'https://b.example', count: 3, latest: '2026-12-26T10:00:00Z', items: ['a', 'b'] }]}
        nameOf={(id) => (id === 'a' ? 'Bank' : undefined)}
      />,
    );
    expect(screen.getByText(/3 changes made on https:\/\/b\.example could not be kept\. Bank/)).toBeInTheDocument();
  });

  it('shows nothing when nothing was lost', () => {
    const { container } = renderWithIntl(<NotKeptView lost={[]} nameOf={() => undefined} />);
    expect(container).toBeEmptyDOMElement();
  });
});
