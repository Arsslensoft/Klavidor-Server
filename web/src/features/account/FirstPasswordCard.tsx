// The first master password of an account that has none: one this server took over from another
// server, whose password didn't come with it. The server says which accounts may.
import { type FormEvent, useId, useState } from 'react';
import type { WebauthnProof } from '@/api/twoStep';
import { EmergencySheet } from '@/features/secretKey/EmergencySheet';
import { useT } from '@/i18n';
import '@/i18n/account';
import { NEW_PASSWORD_MESSAGES, type NewPasswordProblem, newPasswordProblem, strengthReady } from '@/lib/passwordRule';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { PasswordInput } from '@/ui/PasswordInput';
import { StrengthMeter } from '@/ui/StrengthMeter';
import { focusStep } from '@/ui/reveal';
import { type KeyProof, ProofInput, type StepProof } from './ProofInput';

export interface FirstPasswordCardProps {
  /** The password was set here: the card says so instead of asking. */
  done: boolean;
  /** The account has a passkey or security key to prove itself with. */
  hasKey: boolean;
  email: string;
  /** The person's name, which counts against a password built on it. */
  name?: string | undefined;
  /** Undefined where this browser can't use a key. */
  keyProof: KeyProof | undefined;
  busy: boolean;
  /**
   * The Secret Key the password goes with: the one the account has, or a new one (`made`), whose
   * sheet is saved before anything else. Undefined when that failed, which the page says.
   */
  secretKey: () => Promise<{ key: string; made: boolean } | undefined>;
  set: (password: string, proof: WebauthnProof, secretKey: string) => Promise<boolean>;
}

export function FirstPasswordCard({ done, hasKey, email, name, keyProof, busy, secretKey, set }: FirstPasswordCardProps) {
  const t = useT();
  const ids = { next: useId(), again: useId() };
  // The key the password goes with, and whether its sheet still has to be saved.
  const [open, setOpen] = useState<{ key: string; sheet: boolean }>();
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [proof, setProof] = useState<StepProof>('');
  const [problem, setProblem] = useState<'error.passwordShort' | 'error.passwordWeak' | 'error.passwordUnchecked' | 'error.passwordMismatch'>();
  const ready = next !== '' && again !== '' && typeof proof === 'object';

  async function start() {
    const found = await secretKey();
    if (found) setOpen({ key: found.key, sheet: found.made });
  }

  function close() {
    setOpen(undefined);
    setNext('');
    setAgain('');
    setProof('');
    setProblem(undefined);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !open || !ready || typeof proof !== 'object') return;
    await strengthReady();
    const rule: NewPasswordProblem | undefined = newPasswordProblem(next, [email, name ?? '']);
    const found =
      rule === 'short'
        ? 'error.passwordShort'
        : next !== again
          ? 'error.passwordMismatch'
          : rule
            ? NEW_PASSWORD_MESSAGES[rule]
            : undefined;
    setProblem(found);
    if (found) return;
    const ok = await set(next, proof, open.key);
    // A key's answer works once, whether the call went through or not.
    setProof('');
    if (ok) close();
  }

  return (
    <section className="card pad" aria-labelledby="h-first-pw">
      <h2 id="h-first-pw">{t('security.firstPassword.title')}</h2>
      {done ? (
        <div ref={focusStep} tabIndex={-1}>
          <Notice live>
            <p>{t('security.firstPassword.done')}</p>
          </Notice>
        </div>
      ) : (
        <>
          <p className="hint">{t('security.firstPassword.hint')}</p>
          {!hasKey ? (
            <Notice>{t('security.firstPassword.needKey')}</Notice>
          ) : !keyProof ? (
            <Notice tone="warn">{t('security.noPassword.keyUnavailable')}</Notice>
          ) : !open ? (
            <div className="actions">
              <Button isDisabled={busy} onPress={() => void start()}>
                {t('security.firstPassword.open')}
              </Button>
            </div>
          ) : open.sheet ? (
            <EmergencySheet
              email={email}
              secretKey={open.key}
              busy={busy}
              doneLabel={t('secretKey.sheet.continue')}
              onDone={() => setOpen({ key: open.key, sheet: false })}
              onCancel={close}
            />
          ) : (
            <form className="stack" onSubmit={(event) => void submit(event)} noValidate>
              <div className="field" ref={focusStep}>
                <label htmlFor={ids.next}>{t('profile.pw.new')}</label>
                <PasswordInput
                  id={ids.next}
                  autoComplete="new-password"
                  value={next}
                  onChange={(event) => setNext(event.target.value)}
                  placeholder={t('ph.newPassword')}
                />
                <StrengthMeter password={next} about={[email, name ?? '']} />
                <span className="hint">{t('profile.pw.new.hint')}</span>
              </div>
              <div className="field">
                <label htmlFor={ids.again}>{t('profile.pw.again')}</label>
                <PasswordInput
                  id={ids.again}
                  autoComplete="new-password"
                  value={again}
                  onChange={(event) => setAgain(event.target.value)}
                  placeholder={t('ph.again')}
                />
              </div>
              {problem ? (
                <Notice tone="error" live>
                  <p>{t(problem)}</p>
                </Notice>
              ) : null}
              <p className="hint">{t('security.noPassword.key')}</p>
              <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} keyOnly />
              <div className="actions">
                <Button type="submit" variant="primary" isDisabled={busy || !ready}>
                  {t('security.firstPassword.confirm')}
                </Button>
                <Button isDisabled={busy} onPress={close}>
                  {t('action.cancel')}
                </Button>
              </div>
            </form>
          )}
        </>
      )}
    </section>
  );
}
