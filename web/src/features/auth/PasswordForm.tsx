import { zodResolver } from '@hookform/resolvers/zod';
import { useEffect, useState } from 'react';
import { useForm, useWatch } from 'react-hook-form';
import { type SecretKeyStore, secretKeys } from '@/features/secretKey/store';
import { readSecretKeyInput } from '@/features/secretKey/text';
import { type MessageId, useT } from '@/i18n';
import '@/i18n/account';
import { type PasswordValues, passwordSchema } from '@/lib/schemas';
import { Button } from '@/ui/Button';
import { Field } from '@/ui/fields';
import { Notice } from '@/ui/Notice';
import { canScan } from './qrDetect';
import { Scanner } from './RecoveryKitUnlock';

/** What this browser knows of the account's Secret Key. */
interface Known {
  held: boolean;
  used: boolean;
  shared: boolean;
  /** A key was sent or brought along, and the account may have none. */
  mayBeWithout: boolean;
}

const NOTHING_KNOWN: Known = { held: false, used: false, shared: false, mayBeWithout: false };

/**
 * The master-password box and its button, with the Secret Key where one may be needed: on a browser
 * that holds none, the sign-in form offers the box, and the unlock form shows it once the account is
 * known to use one or an attempt has failed. Where the browser holds the key, it isn't asked. Where
 * a key may or may not have reached the account, the person can say it has none after a failed try.
 */
export function PasswordForm({
  onSubmit,
  submitLabel,
  pending,
  showSecretKey,
  offerSecretKey,
  accountHasKey,
  email,
  store = secretKeys,
  error,
}: {
  onSubmit: (password: string, secretKey?: string, options?: { shared?: boolean; withoutKey?: boolean }) => void;
  submitLabel: string;
  pending?: boolean;
  /** The last attempt needs the key typed. */
  showSecretKey?: boolean;
  /** Offers the box wherever this browser holds no key (the sign-in form of a new device). */
  offerSecretKey?: boolean;
  /** The server says the account has a key: it is asked wherever this browser holds none. */
  accountHasKey?: boolean;
  /** The account's address, to see whether this browser holds its key. */
  email?: string;
  store?: SecretKeyStore;
  error?: { id: MessageId; values?: Record<string, string | number> } | undefined;
}) {
  const t = useT();
  const { control, handleSubmit, setValue } = useForm<PasswordValues>({
    resolver: zodResolver(passwordSchema),
    defaultValues: { password: '', secretKey: '' },
  });
  const [known, setKnown] = useState<Known>();
  const [shared, setShared] = useState<boolean>();
  const [other, setOther] = useState(false);
  const [without, setWithout] = useState(false);
  const [scanning, setScanning] = useState(false);
  const typed = useWatch({ control, name: 'secretKey' }) ?? '';

  useEffect(() => {
    let live = true;
    if (!email) {
      setKnown(NOTHING_KNOWN);
      return;
    }
    void store.find(email).then(
      (held) => {
        if (!live) return;
        setKnown({
          held: held.current !== undefined || held.pending !== undefined || held.carried !== undefined,
          used: held.used,
          shared: held.shared,
          mayBeWithout: held.mayBeWithout,
        });
      },
      () => {
        if (live) setKnown(NOTHING_KNOWN);
      },
    );
    return () => {
      live = false;
    };
  }, [email, store]);

  const shown =
    showSecretKey === true ||
    other ||
    (known !== undefined && !known.held && (offerSecretKey === true || accountHasKey === true || known.used));
  // An account that has used a key here is named as one that needs it.
  const needed = known?.used === true || accountHasKey === true;
  const offersNone = known?.mayBeWithout === true && (error !== undefined || showSecretKey === true);
  const sheet = shown ? readSecretKeyInput(typed) : undefined;
  // A sheet says whose it is: one of another account or server is pointed out, not refused.
  const otherSheet =
    (sheet?.email !== undefined && email !== undefined && sheet.email.toLowerCase() !== email.trim().toLowerCase()) ||
    (sheet?.server !== undefined && sheet.server !== window.location.origin);

  const sharedBox = (
    <label className="check">
      <input
        type="checkbox"
        checked={shared ?? known?.shared ?? false}
        onChange={(event) => setShared(event.target.checked)}
      />{' '}
      {t('secretKey.sharedComputer')}
    </label>
  );

  return (
    <form
      className="stack"
      noValidate
      onSubmit={handleSubmit((values) => {
        const key = shown ? values.secretKey?.trim() : undefined;
        if (offersNone && without) onSubmit(values.password, undefined, { withoutKey: true });
        else if (key) onSubmit(values.password, key, { shared: shared ?? known?.shared ?? false });
        // The tick counts without a key typed too: the one this browser holds must not stay.
        else if (shared !== undefined) onSubmit(values.password, undefined, { shared });
        else onSubmit(values.password);
      })}
    >
      <Field
        control={control}
        name="password"
        label={t('field.masterPassword')}
        type="password"
        autoComplete="current-password"
        large
        autoFocus={!showSecretKey}
        placeholder={t('ph.masterPassword')}
      />
      {shown ? (
        <>
          <Field
            control={control}
            name="secretKey"
            label={t(needed ? 'password.secretKeyLabel' : 'password.secretKeyOptional')}
            hint={t('password.secretKeyHint')}
            type="text"
            autoComplete="off"
            large
            mono
            autoFocus={needed && !known?.held}
            placeholder={t('ph.secretKey')}
          />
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
              onText={(text) => {
                setValue('secretKey', text);
                setScanning(false);
              }}
              onStop={() => setScanning(false)}
            />
          ) : null}
          {otherSheet ? (
            <Notice tone="warn" live>
              <p>{t('secretKey.otherSheet')}</p>
            </Notice>
          ) : null}
          {sharedBox}
        </>
      ) : known?.held ? (
        <>
          <div className="actions">
            <Button size="small" onPress={() => setOther(true)}>
              {t('secretKey.useOther')}
            </Button>
          </div>
          {sharedBox}
        </>
      ) : null}
      {offersNone ? (
        <div className="field">
          <label className="check">
            <input type="checkbox" checked={without} onChange={(event) => setWithout(event.target.checked)} />{' '}
            {t('password.noSecretKey')}
          </label>
          <span className="hint">{t('password.noSecretKeyHint')}</span>
        </div>
      ) : null}
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      <Button type="submit" variant="primary" size="large" block isDisabled={pending}>
        {pending ? t('signIn.opening') : submitLabel}
      </Button>
    </form>
  );
}
