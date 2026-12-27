// What a passkey sign-in may have to ask before it opens the vault: the Secret Key, on a browser
// that does not hold it, and, for an older copy of the vault key, the account's fingerprint.
import { type FormEvent, useId, useState } from 'react';
import { useT } from '@/i18n';
import { pickAtRandom } from '@/lib/pickAtRandom';
import { AppDialog } from '@/ui/AppDialog';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { canScan } from './qrDetect';
import { Scanner } from './RecoveryKitUnlock';

/** How many of the fingerprint's groups are hidden and typed. */
const ASKED_GROUPS = 4;

export function SecretKeyPrompt({
  wrong,
  onGive,
  onSkip,
}: {
  wrong: boolean;
  onGive: (given: { text: string; shared: boolean }) => void;
  onSkip: () => void;
}) {
  const t = useT();
  const id = useId();
  const [text, setText] = useState('');
  const [shared, setShared] = useState(false);
  const [scanning, setScanning] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (text.trim() !== '') onGive({ text: text.trim(), shared });
  }

  return (
    <AppDialog isOpen onOpenChange={(open) => (open ? undefined : onSkip())} title={t('passkey.secretKey.title')}>
      <form className="stack" onSubmit={submit} noValidate>
        <p>{t('passkey.secretKey.body')}</p>
        <div className="field">
          <label htmlFor={id}>{t('password.secretKeyLabel')}</label>
          <input
            id={id}
            type="text"
            className="mono"
            autoComplete="off"
            spellCheck={false}
            autoFocus
            value={text}
            placeholder={t('ph.secretKey')}
            onChange={(event) => setText(event.target.value)}
          />
          <span className="hint">{t('password.secretKeyHint')}</span>
        </div>
        {canScan() && !scanning ? (
          <div className="actions">
            <Button size="small" onPress={() => setScanning(true)}>
              {t('secretKey.scan')}
            </Button>
          </div>
        ) : null}
        {scanning ? (
          <Scanner
            prompt={t('secretKey.scanning')}
            onText={(found) => {
              setText(found);
              setScanning(false);
            }}
            onStop={() => setScanning(false)}
          />
        ) : null}
        <label className="check">
          <input type="checkbox" checked={shared} onChange={(event) => setShared(event.target.checked)} />{' '}
          {t('secretKey.sharedComputer')}
        </label>
        {wrong ? (
          <Notice tone="error" live>
            <p>{t('passkey.secretKey.wrong')}</p>
          </Notice>
        ) : null}
        <div className="actions">
          <Button type="submit" variant="primary" isDisabled={text.trim() === ''}>
            {t('passkey.secretKey.open')}
          </Button>
          <Button onPress={onSkip}>{t('passkey.secretKey.skip')}</Button>
        </div>
      </form>
    </AppDialog>
  );
}

/** The server gave an older copy of the vault key than this passkey had here before. */
export function OlderCopyPrompt({ onAnswer }: { onAnswer: (look: boolean) => void }) {
  const t = useT();
  return (
    <AppDialog isOpen onOpenChange={(open) => (open ? undefined : onAnswer(false))} title={t('passkey.older.title')}>
      <div className="stack">
        <p>{t('passkey.older.body')}</p>
        <div className="actions">
          <Button variant="primary" onPress={() => onAnswer(false)}>
            {t('passkey.older.refuse')}
          </Button>
          <Button onPress={() => onAnswer(true)}>{t('passkey.older.go')}</Button>
        </div>
      </div>
    </AppDialog>
  );
}

/**
 * Four groups of the fingerprint, picked at random once the keys are here, are hidden and typed as
 * another device shows them. Where the person may have nothing to compare with, they can say so,
 * and go on only past a warning.
 */
export function ComparePrompt({
  fingerprint,
  mayGoWithout,
  onAnswer,
}: {
  fingerprint: string;
  /** The account has no master password, so there may be no other way in. */
  mayGoWithout?: boolean;
  onAnswer: (same: boolean | 'uncompared') => void;
}) {
  const t = useT();
  const id = useId();
  const groups = fingerprint.trim().split(/\s+/);
  const [asked] = useState(() => pickAtRandom(ASKED_GROUPS, groups.length));
  const [typed, setTyped] = useState<Record<number, string>>({});
  const answers = asked.map((group) => ({ want: groups[group] ?? '', got: (typed[group] ?? '').replace(/\s+/g, '') }));
  const right = answers.length > 0 && answers.every(({ want, got }) => want !== '' && got === want);
  const filled = answers.every(({ want, got }) => got.length >= want.length);
  const [nothing, setNothing] = useState(false);

  if (nothing) {
    return (
      <AppDialog isOpen onOpenChange={(open) => (open ? undefined : onAnswer(false))} title={t('passkey.compare.nothing')}>
        <div className="stack">
          <Notice tone="warn" live>
            <p>{t('passkey.compare.nothing.warning')}</p>
          </Notice>
          <div className="actions">
            <Button variant="primary" onPress={() => onAnswer(false)}>
              {t('passkey.compare.refuse')}
            </Button>
            <Button onPress={() => onAnswer('uncompared')}>{t('passkey.compare.nothing.go')}</Button>
          </div>
        </div>
      </AppDialog>
    );
  }

  return (
    <AppDialog isOpen onOpenChange={(open) => (open ? undefined : onAnswer(false))} title={t('passkey.compare.title')}>
      <form
        className="stack"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (right) onAnswer(true);
        }}
      >
        <p>{t('passkey.compare.body')}</p>
        <div role="group" aria-label={t('passkey.compare.numbers')}>
          <p className="fp">
            {groups.map((group, i) => (asked.includes(i) ? '\u2022'.repeat(group.length) : group)).join(' ')}
          </p>
        </div>
        {asked.map((group) => (
          <div className="field" key={group}>
            <label htmlFor={`${id}-${group}`}>{t('passkey.compare.group', { n: group + 1 })}</label>
            <input
              id={`${id}-${group}`}
              type="text"
              inputMode="numeric"
              className="mono"
              autoComplete="off"
              value={typed[group] ?? ''}
              onChange={(event) => setTyped((held) => ({ ...held, [group]: event.target.value }))}
            />
          </div>
        ))}
        {filled && !right ? (
          <Notice tone="warn" live>
            <p>{t('passkey.compare.wrong')}</p>
          </Notice>
        ) : null}
        <div className="actions">
          <Button type="submit" variant="primary" isDisabled={!right}>
            {t('passkey.compare.open')}
          </Button>
          <Button onPress={() => onAnswer(false)}>{t('passkey.compare.refuse')}</Button>
        </div>
        {mayGoWithout ? (
          <div className="actions">
            <Button size="small" onPress={() => setNothing(true)}>
              {t('passkey.compare.nothing')}
            </Button>
          </div>
        ) : null}
      </form>
    </AppDialog>
  );
}
