// The vectors are kemlock-core's (test/features/safe_codes/safe_code_otp_test.dart); the link and the
// words are the ones its rules give for the same key.
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_PERIOD,
  type SafeCode,
  counterAt,
  digitsAt,
  formatDigits,
  formatRemaining,
  formatWords,
  isValidSecret,
  newSecret,
  remainingAt,
  safeCodeOf,
  safeCodeUri,
  showsPrevious,
  wordIndices,
  wordListOf,
  wordsAt,
} from './safeCode';

const RFC_KEY = new TextEncoder().encode('12345678901234567890');
const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

const code = (more: Partial<SafeCode> = {}): SafeCode => ({
  name: 'Family',
  secret: RFC_SECRET,
  period: 300,
  wordlist: 'eff_en',
  rotatedAt: undefined,
  ...more,
});

describe('digits', () => {
  it.each([
    [59, '287082'],
    [1111111109, '081804'],
    [1234567890, '005924'],
  ])('at %i are %s for a 30 s code', async (nowSec, digits) => {
    await expect(digitsAt(code({ period: 30 }), counterAt(30, nowSec))).resolves.toBe(digits);
  });

  it('of the window before are the ones shown in it', async () => {
    const before = await digitsAt(code(), counterAt(300, 1700000100));
    await expect(digitsAt(code(), counterAt(300, 1700000400) - 1)).resolves.toBe(before);
  });

  it('are none for a secret that cannot be used', async () => {
    await expect(digitsAt(code({ secret: 'SUPERSECRET!BAD' }), 1)).resolves.toBeUndefined();
    await expect(digitsAt(code({ secret: 'AA' }), 1)).resolves.toBeUndefined();
  });
});

describe('windows', () => {
  it('count from the epoch and say what is left', () => {
    expect(counterAt(300, 1700000100)).toBe(5666667);
    expect(remainingAt(300, 1700000100)).toBe(300);
    expect(remainingAt(300, 1700000399)).toBe(1);
  });

  it('show the code before for 45 s, and always in compatibility mode', () => {
    expect([300, 344, 345, 599].map((now) => showsPrevious(300, now))).toEqual([true, true, false, false]);
    expect([30, 59].map((now) => showsPrevious(30, now))).toEqual([true, true]);
  });
});

describe('words', () => {
  it("are core's", async () => {
    await expect(wordIndices(RFC_KEY, 1, 7776)).resolves.toEqual([2997, 5786]);
    await expect(wordIndices(RFC_KEY, 5666667, 7776)).resolves.toEqual([4413, 6530]);
    await expect(wordsAt(code(), 1)).resolves.toEqual(['grazing', 'serve']);
    await expect(wordsAt(code(), 5666667)).resolves.toEqual(['overwrite', 'sugar']);
  });

  it('come from the whole list the apps use', async () => {
    const list = await wordListOf('eff_en');
    expect(list).toHaveLength(7776);
    expect([list?.[0], list?.at(-1)]).toEqual(['abacus', 'zoom']);
  });

  it('are none for another list or an unusable secret', async () => {
    await expect(wordsAt(code({ wordlist: 'eff_fr' }), 1)).resolves.toBeUndefined();
    await expect(wordsAt(code({ secret: '' }), 1)).resolves.toBeUndefined();
  });
});

describe('a stored code', () => {
  it('is read as core reads it', () => {
    expect(safeCodeOf({ name: 'Mom', secret: RFC_SECRET, period: 30.0, rotatedAt: 1700000000000 })).toEqual({
      name: 'Mom',
      secret: RFC_SECRET,
      period: 30,
      wordlist: 'eff_en',
      rotatedAt: 1700000000000,
    });
    for (const period of [undefined, 5, 86401, '30']) expect(safeCodeOf({ period }).period).toBe(DEFAULT_PERIOD);
  });

  it('gets a secret of 20 random bytes', () => {
    const made = newSecret();
    expect(made).toMatch(/^[A-Z2-7]{32}$/);
    expect(isValidSecret(made)).toBe(true);
    expect(newSecret()).not.toBe(made);
  });
});

describe('as written on a screen', () => {
  it('groups the digits and joins the words', () => {
    expect(formatDigits('482910')).toBe('482 910');
    expect(formatWords(['amber', 'falcon'])).toBe('amber · falcon');
    expect(formatRemaining(300, 245)).toBe('4:05');
    expect(formatRemaining(30, 12)).toBe('12s');
  });
});

describe('the link of the QR code', () => {
  it("is core's", () => {
    expect(safeCodeUri(code({ name: 'Famille Été' }))).toBe(
      'otpauth://totp/Klavidor%20Safe%20Code:Famille%20%C3%89t%C3%A9?issuer=Klavidor%20Safe%20Code' +
        `&secret=${RFC_SECRET}&algorithm=SHA1&digits=6&period=300&kemlock=safe_code&wordlist=eff_en`,
    );
  });

  it('keeps direction characters out of the name', () => {
    expect(safeCodeUri(code({ name: '‮  ' }))).toContain(':Safe%20Code?');
  });

  it('is not made of a secret that cannot be used', () => {
    expect(safeCodeUri(code({ secret: 'SUPERSECRET!BAD' }))).toBeUndefined();
    expect(safeCodeUri(code({ secret: 'AA' }))).toBeUndefined();
  });
});
