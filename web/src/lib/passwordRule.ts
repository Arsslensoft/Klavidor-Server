// What a master password needs where one is set (never where one is typed to open a vault): twelve
// characters and a score of 3 from the bundled estimator, the same rule the other Klavidor apps have.
import { loadEstimator, loadedEstimator } from '@/features/reports/strength';
import { type Strength, passwordStrength } from './password';

export const MASTER_PASSWORD_MIN = 12;
/** The lowest strength score a new master password may have, of 0 to 4. */
export const MASTER_PASSWORD_MIN_SCORE = 3;

export type NewPasswordProblem = 'short' | 'weak' | 'unchecked';

export const NEW_PASSWORD_MESSAGES = {
  short: 'error.passwordShort',
  weak: 'error.passwordWeak',
  unchecked: 'error.passwordUnchecked',
} as const satisfies Record<NewPasswordProblem, string>;

/**
 * The words that make a password easier to guess here: those about the person, the name of this
 * server and each part of it, and the product's. Each is there whole and word by word: a name written
 * with another sign between its words is still the name.
 */
export function passwordWords(about: readonly string[] = [], host: string = globalThis.location?.hostname ?? ''): string[] {
  const site = host === '' ? [] : [host, ...host.split('.')];
  const all = [...about, ...site, 'klavidor', 'kemlock'].flatMap((text) => [text, ...text.split(/[^\p{L}\p{N}]+/u)]);
  return [...new Set(all)].filter((word) => word !== '');
}

/** The password with each of `words` of three signs or more taken out. */
export function withoutWords(password: string, words: readonly string[]): string {
  return [...words]
    .filter((word) => word.length >= 3)
    .sort((a, b) => b.length - a.length)
    .reduce((left, word) => left.replace(new RegExp(word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'giu'), ''), password);
}

/**
 * The 0 to 4 score a new password is held to. The estimator counts joined words as several things to
 * guess, however well known each is, so what is left without the words has to be hard to guess too.
 */
export function newPasswordScore(password: string, words: readonly string[]): Strength {
  return Math.min(passwordStrength(password, words), passwordStrength(withoutWords(password, words), words)) as Strength;
}

/**
 * What is wrong with a new master password, if anything. `userInputs` are words about the person
 * (address, name) that make a password easier to guess. Until the estimator has loaded nothing can
 * be judged (`unchecked`), so call `strengthReady` before judging what is about to be sent.
 */
export function newPasswordProblem(password: string, userInputs: readonly string[] = []): NewPasswordProblem | undefined {
  if ([...password].length < MASTER_PASSWORD_MIN) return 'short';
  if (!loadedEstimator()) return 'unchecked';
  return newPasswordScore(password, passwordWords(userInputs)) < MASTER_PASSWORD_MIN_SCORE ? 'weak' : undefined;
}

/** Loads the estimator, if it isn't yet. A failed load leaves the rule closed, and is retried next time. */
export async function strengthReady(): Promise<void> {
  if (loadedEstimator()) return;
  await loadEstimator().then(
    () => undefined,
    () => undefined,
  );
}
