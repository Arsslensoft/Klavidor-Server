import { describe, expect, it } from 'vitest';
import { pickAtRandom } from './pickAtRandom';

describe('picking at random', () => {
  it('gives that many different numbers in range, ascending', () => {
    for (let round = 0; round < 50; round += 1) {
      const picked = pickAtRandom(4, 12);
      expect(picked).toHaveLength(4);
      expect(new Set(picked).size).toBe(4);
      expect([...picked].sort((x, y) => x - y)).toEqual(picked);
      expect(picked.every((n) => n >= 0 && n < 12)).toBe(true);
    }
  });

  it('gives them all where fewer are there', () => {
    expect(pickAtRandom(4, 2)).toEqual([0, 1]);
    expect(pickAtRandom(4, 0)).toEqual([]);
  });

  it('is not the same pick every time', () => {
    const seen = new Set(Array.from({ length: 40 }, () => pickAtRandom(2, 5).join()));
    expect(seen.size).toBeGreaterThan(1);
  });
});
