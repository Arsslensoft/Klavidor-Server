/**
 * `count` of the numbers from 0 to `of` - 1, ascending, picked at random: every number as likely as
 * another. All of them where `count` is more than there are.
 */
export function pickAtRandom(count: number, of: number): number[] {
  const left = Array.from({ length: of }, (_, n) => n);
  const picked: number[] = [];
  while (picked.length < count && left.length > 0) {
    const [value = 0] = globalThis.crypto.getRandomValues(new Uint32Array(1));
    // Of a range that divides evenly, so that no number is likelier than another.
    if (value < 2 ** 32 - (2 ** 32 % left.length)) picked.push(...left.splice(value % left.length, 1));
  }
  return picked.sort((x, y) => x - y);
}
