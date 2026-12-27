import { describe, expect, it } from 'vitest';
import { newPasswordProblem, passwordWords, strengthReady } from './passwordRule';

describe('the words a password is easier to guess by', () => {
  it('has those about the person, the server with each part of its name, and the product', () => {
    expect(passwordWords(['ada@example.org', ''], 'vault.lantern-family.org')).toEqual([
      'ada@example.org',
      'ada',
      'example',
      'org',
      'vault.lantern-family.org',
      'vault',
      'lantern',
      'family',
      'lantern-family',
      'klavidor',
      'kemlock',
    ]);
  });

  it('judges nothing before the check has loaded, and says so', () => {
    expect(newPasswordProblem('tarmac lantern pickle orbit')).toBe('unchecked');
    expect(newPasswordProblem('short')).toBe('short');
  });

  it('counts them against a new password', async () => {
    await strengthReady();
    for (const password of ['Marigold-Quill', 'quill.marigold', 'Marigold_Quill_2024']) {
      expect(newPasswordProblem(password, ['Marigold Quill'])).toBe('weak');
    }
    // A name among other words costs a long passphrase nothing.
    expect(newPasswordProblem('tarmac lantern pickle orbit', ['Orbit'])).toBeUndefined();
  });
});
