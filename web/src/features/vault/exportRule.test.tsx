import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { renderHook, waitFor } from '@testing-library/react';
import { createElement, type ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { useExportRule } from './exportRule';
import type { VaultItem } from './vault';

const forSpace = vi.hoisted(() => vi.fn());
vi.mock('@/api/policies', () => ({ createPoliciesApi: () => ({ forSpace }) }));

const SPACE = '00000000-0000-4000-8000-0000000000bb';

function item(kind: string, owner: string): VaultItem {
  return {
    id: 'i1',
    owner,
    kind,
    revision: 1,
    keyVersion: 1,
    data: { name: 'Family' },
    sizes: { ciphertext: 0, itemKey: 0 },
  };
}

const shared = item('safe-code', `space:${SPACE}`);

function rule(items: VaultItem[]) {
  const client = new QueryClient();
  return renderHook(() => useExportRule(items), {
    wrapper: ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client }, children),
  }).result;
}

describe('which safe codes stay in their space', () => {
  beforeEach(() => {
    forSpace.mockReset();
  });

  it('asks nothing for your own safe code, or for another kind in a space', () => {
    const own = item('safe-code', 'user:u1');
    const login = item('login', `space:${SPACE}`);
    const result = rule([own, login]);
    expect(result.current.stays(own)).toBe(false);
    expect(result.current.stays(login)).toBe(false);
    expect(result.current.checking).toBe(false);
    expect(forSpace).not.toHaveBeenCalled();
  });

  it('keeps it until the space is known to allow export', async () => {
    forSpace.mockResolvedValue({ policies: { disableExport: false } });
    const result = rule([shared]);
    expect(result.current.stays(shared)).toBe(true);
    expect(result.current.checking).toBe(true);
    await waitFor(() => expect(result.current.stays(shared)).toBe(false));
    expect(forSpace).toHaveBeenCalledWith(SPACE);
  });

  it('keeps it where the space forbids export', async () => {
    forSpace.mockResolvedValue({ policies: { disableExport: true } });
    const result = rule([shared]);
    await waitFor(() => expect(result.current.checking).toBe(false));
    expect(result.current.stays(shared)).toBe(true);
  });

  it('keeps it where the rule cannot be read', async () => {
    forSpace.mockImplementation(() => Promise.reject(new Error('offline')));
    const result = rule([shared]);
    await waitFor(() => expect(result.current.checking).toBe(false));
    expect(result.current.stays(shared)).toBe(true);
  });
});
