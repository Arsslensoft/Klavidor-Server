// How strong the password being made is: four bars and a sentence, under the master password of a
// new account.
import { type MessageId, useT } from '@/i18n';
import { passwordWords, withoutWords } from '@/lib/passwordRule';
import { useStrength } from '@/lib/useStrength';

/** `about` are the person's address and name, which the meter counts against the password. */
export function StrengthMeter({ password, about }: { password: string; about?: readonly string[] }) {
  const t = useT();
  // The score the rule holds the password to (`newPasswordScore`), so the meter can't promise more.
  const words = passwordWords(about);
  const whole = useStrength(password, words);
  const rest = useStrength(withoutWords(password, words), words);
  const strength = Math.min(whole, rest);
  return (
    <>
      <div className="meter" aria-hidden="true">
        {[1, 2, 3, 4].map((n) => (
          <span key={n} className={n <= strength ? 'on' : undefined} />
        ))}
      </div>
      {password ? (
        <span className="hint" aria-live="polite">
          {t(`setup.admin.strength.${strength}` as MessageId)}
        </span>
      ) : null}
    </>
  );
}
