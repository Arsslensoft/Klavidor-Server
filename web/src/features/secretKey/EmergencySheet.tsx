// The emergency sheet: the one place a Secret Key is written down. Shown right after a key is made
// (and again on request), to print or save as PDF. To go on, the person types the key's last group,
// which shows they can read it off what they kept. The password line is left empty: it is never
// filled in here.
import { type FormEvent, useId, useState } from 'react';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { CopyButton } from '@/ui/CopyButton';
import { Notice } from '@/ui/Notice';
import { QrCode } from '@/ui/QrCode';
import { focusStep, reveal } from '@/ui/reveal';
import '@/styles/account.css';
import { SharedComputerCheck } from './SharedComputerCheck';
import { matchesLastGroup, sheetText } from './text';

export interface EmergencySheetProps {
  email: string;
  secretKey: string;
  /** The web address this vault is at. */
  server?: string;
  /** The person typed the last group. */
  onDone: () => void;
  onCancel?: (() => void) | undefined;
  /** What the button that goes on says. */
  doneLabel: string;
  busy?: boolean | undefined;
  /** Why what came after the sheet failed. */
  error?: string | undefined;
  /** False where the sheet is only looked at again: nothing is typed to leave it. */
  confirm?: boolean | undefined;
}

export function EmergencySheet({
  email,
  secretKey,
  server = window.location.origin,
  onDone,
  onCancel,
  doneLabel,
  busy,
  error,
  confirm = true,
}: EmergencySheetProps) {
  const t = useT();
  const id = useId();
  const title = useId();
  const [typed, setTyped] = useState('');
  const [wrong, setWrong] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    if (!matchesLastGroup(secretKey, typed)) {
      setWrong(true);
      return;
    }
    onDone();
  }

  return (
    <section ref={reveal} className="stack kit-sheet" aria-labelledby={title}>
      <h2 id={title} ref={focusStep} tabIndex={-1}>
        {t('secretKey.sheet.title')}
      </h2>
      <p>{t('secretKey.sheet.intro')}</p>
      <Notice tone="warn">{t('secretKey.sheet.warning')}</Notice>
      <dl className="stack">
        <div>
          <dt className="hint">{t('secretKey.sheet.server')}</dt>
          <dd className="kit-text">{server}</dd>
        </div>
        <div>
          <dt className="hint">{t('field.email')}</dt>
          <dd className="kit-text">{email}</dd>
        </div>
        <div>
          <dt className="hint">{t('password.secretKeyLabel')}</dt>
          <dd className="mono kit-text" data-testid="secret-key">
            {secretKey}
          </dd>
          <dd className="kit-noprint">
            <CopyButton value={secretKey} label={t('secretKey.sheet.copy')} secret />
          </dd>
        </div>
      </dl>
      <QrCode text={sheetText(server, email, secretKey)} label={t('secretKey.sheet.qr')} />
      <p className="kit-text">
        {t('secretKey.sheet.password')} ______________________________
      </p>
      <div className="actions kit-noprint">
        <Button onPress={() => window.print()}>{t('secretKey.sheet.print')}</Button>
      </div>
      {!confirm ? (
        <div className="actions kit-noprint">
          <Button variant="primary" onPress={onDone}>
            {doneLabel}
          </Button>
        </div>
      ) : (
      <form className="stack kit-noprint" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor={id}>{t('secretKey.sheet.typeLast')}</label>
          <input
            id={id}
            type="text"
            className="mono"
            autoComplete="off"
            autoCapitalize="characters"
            spellCheck={false}
            maxLength={8}
            value={typed}
            onChange={(event) => {
              setTyped(event.target.value);
              setWrong(false);
            }}
          />
        </div>
        <SharedComputerCheck email={email} />
        {wrong ? (
          <Notice tone="error" live>
            <p>{t('secretKey.sheet.wrongGroup')}</p>
          </Notice>
        ) : null}
        {error ? (
          <Notice tone="error" live>
            <p>{error}</p>
          </Notice>
        ) : null}
        <div className="actions">
          <Button type="submit" variant="primary" isDisabled={busy || typed.trim() === ''}>
            {doneLabel}
          </Button>
          {onCancel ? (
            <Button isDisabled={busy} onPress={onCancel}>
              {t('action.cancel')}
            </Button>
          ) : null}
        </div>
      </form>
      )}
    </section>
  );
}
