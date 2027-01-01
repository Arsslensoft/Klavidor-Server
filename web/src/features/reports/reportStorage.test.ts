import { describe, expect, it } from 'vitest';
import { registeredLocalStores } from '@/local/registry';
import type { LocalSeal } from '@/spaces/anchors';
import { readHitIds, writeHitIds } from './listHits';
import { addLocalDismissal, readLocalDismissals } from './localDismissals';
import { type BrowserStore, openReportStorage, resealReportStorage, sealReportStorage } from './reportStorage';

function memory(initial: Record<string, string> = {}): BrowserStore & { map: Map<string, string> } {
  const map = new Map(Object.entries(initial));
  return {
    map,
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => void map.set(key, value),
    removeItem: (key) => void map.delete(key),
  };
}

/** Seals under a key of its own, which `locked` takes away. */
function fakeSeal(key = 'k1'): LocalSeal & { locked: boolean } {
  const seal = {
    locked: false,
    async sealLocal(label: string, text: string) {
      if (seal.locked) throw new Error('locked');
      return `${key}:${label}:${btoa(text)}`;
    },
    async openLocal(label: string, sealed: string) {
      const prefix = `${key}:${label}:`;
      if (seal.locked || !sealed.startsWith(prefix)) throw new Error('invalid');
      return atob(sealed.slice(prefix.length));
    },
  };
  return seal;
}

describe('what the Security page keeps here', () => {
  it('is stored sealed and read back', async () => {
    const storage = memory();
    const seal = fakeSeal();
    const open = await openReportStorage('u1', seal, storage);
    addLocalDismissal('u1', 'item-a', 'exposed', { at: 1, context: '' }, open);
    writeHitIds('u1', ['compromisedSite:item-b@2022-01-01'], open);
    await open.settled();
    const raw = [...storage.map.entries()].flat().join(' ');
    for (const clear of ['item-a', 'item-b', 'exposed', 'compromisedSite']) expect(raw).not.toContain(clear);
    const again = await openReportStorage('u1', seal, storage);
    expect(readLocalDismissals('u1', again).get('item-a')).toEqual({ exposed: { at: 1, context: '' } });
    expect(readHitIds('u1', again)).toEqual(['compromisedSite:item-b@2022-01-01']);
  });

  it('seals and removes what was stored in the clear, and keeps it', async () => {
    const storage = memory({
      'kemlock.reports.hits.u1': '["compromisedSite:item-b@2022-01-01"]',
      'kemlock.reports.dismissals.u1': '{"item-a":{"weak":{"at":2,"context":""}}}',
    });
    const seal = fakeSeal();
    await sealReportStorage('u1', seal, storage);
    expect([...storage.map.keys()].sort()).toEqual(['klavidor.reports.sealed.dismissals.u1', 'klavidor.reports.sealed.hits.u1']);
    const open = await openReportStorage('u1', seal, storage);
    expect(readHitIds('u1', open)).toEqual(['compromisedSite:item-b@2022-01-01']);
    expect(readLocalDismissals('u1', open).get('item-a')).toEqual({ weak: { at: 2, context: '' } });
  });

  it('keeps the clear value until it can be sealed', async () => {
    const storage = memory({ 'kemlock.reports.hits.u1': '["a"]' });
    const seal = fakeSeal();
    seal.locked = true;
    await sealReportStorage('u1', seal, storage);
    expect(storage.map.get('kemlock.reports.hits.u1')).toBe('["a"]');
  });

  it('is moved to new keys at a replacement', async () => {
    expect(registeredLocalStores()).toContain('report-state');
    const storage = memory();
    const open = await openReportStorage('u1', fakeSeal(), storage);
    writeHitIds('u1', ['a'], open);
    await open.settled();
    await resealReportStorage('u1', async (label, sealed) => fakeSeal('k2').sealLocal(label, await fakeSeal().openLocal(label, sealed)), storage);
    expect(readHitIds('u1', await openReportStorage('u1', fakeSeal('k2'), storage))).toEqual(['a']);
  });
});
