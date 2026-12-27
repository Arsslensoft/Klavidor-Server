// The order in which the server hears of a tab's share: a drop is the last word.
import { describe, expect, it, vi } from 'vitest';
import { encodeB64 } from '@/lib/b64url';
import { createReloadShare } from './reloadShare';

/** A server whose answers to writes are held back until they are let through. */
function slowServer() {
  const heard: string[] = [];
  const waiting: (() => void)[] = [];
  let holding = false;
  return {
    heard,
    hold: () => void (holding = true),
    letThrough: () => {
      holding = false;
      for (const answer of waiting.splice(0)) answer();
    },
    send: vi.fn(async (call: { method: string }) => {
      heard.push(call.method);
      if (holding) await new Promise<void>((resolve) => waiting.push(resolve));
    }),
    request: vi.fn(async () => ({ share: encodeB64(new Uint8Array(32)) }) as never),
  };
}

const settled = () => new Promise((resolve) => setTimeout(resolve, 0));

describe('the server’s share of a reload copy', () => {
  it('is dropped after a renewal that was on its way, never before it', async () => {
    const server = slowServer();
    const share = createReloadShare(server);
    await share.seal(new Uint8Array(8));
    server.hold();
    const renewed = share.renew();
    await settled();
    const dropped = share.drop();
    await settled();
    expect(server.heard).toEqual(['PUT', 'PUT']);
    server.letThrough();
    await Promise.all([renewed, dropped]);
    expect(server.heard).toEqual(['PUT', 'PUT', 'DELETE']);
  });

  it('is not put back by an open that the drop overtook', async () => {
    const server = slowServer();
    let answer: () => void = () => undefined;
    server.request.mockImplementationOnce(
      () => new Promise<never>((resolve) => (answer = () => resolve({ share: encodeB64(new Uint8Array(32)) } as never))),
    );
    const share = createReloadShare(server);
    const opened = share.open(encodeB64(new Uint8Array(40))).catch(() => undefined);
    await share.drop();
    answer();
    await opened;
    expect(server.heard).toEqual([]);
  });

  it('is dropped on the server even where this page left none, when asked so', async () => {
    const server = slowServer();
    const share = createReloadShare(server);
    await share.drop();
    expect(server.heard).toEqual([]);
    await share.drop(true);
    expect(server.heard).toEqual(['DELETE']);
  });
});
