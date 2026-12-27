import { zodResolver } from '@hookform/resolvers/zod';
import { Link, useNavigate } from '@tanstack/react-router';
import { useRef, useState } from 'react';
import { Checkbox } from 'react-aria-components';
import { useForm, useWatch } from 'react-hook-form';
import { createSecurityKeyStepApi } from '@/api/passkeys';
import { api, queryClient, session } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { type MessageId, useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { thisDevice } from '@/lib/device';
import { strengthReady } from '@/lib/passwordRule';
import { type SetupAdminValues, setupAdminSchema } from '@/lib/newPasswordSchemas';
import { createSignIn } from '@/features/auth/signIn';
import { keyToMake } from '@/features/secretKey/account';
import { serverFeatures, syncInBrowser } from '@/features/secretKey/browser';
import { EmergencySheet } from '@/features/secretKey/EmergencySheet';
import { AuthPage } from '@/ui/AuthPage';
import { Button, buttonClass } from '@/ui/Button';
import { Field } from '@/ui/fields';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import { SetupSteps } from '@/ui/SetupSteps';
import { StrengthMeter } from '@/ui/StrengthMeter';
import { setupMemory } from './memory';
import { registerAccount } from './registerAccount';

/** The admin form. It takes no router or network: submitting hands the values to `onSubmit`. */
export function SetupAdminForm({
  onSubmit,
  pending,
  error,
}: {
  onSubmit: (values: SetupAdminValues, options: { passkey: boolean }) => void;
  pending?: boolean;
  error?: { id: MessageId; values?: Record<string, string | number> } | undefined;
}) {
  const t = useT();
  const { control, handleSubmit } = useForm<SetupAdminValues>({
    // The strength rule reads the estimator, which is a chunk of its own.
    resolver: async (values, context, options) => {
      await strengthReady();
      return zodResolver(setupAdminSchema)(values, context, options);
    },
    defaultValues: { name: '', email: '', password: '', confirm: '' },
  });
  const [password, confirm, email, name] = useWatch({ control, name: ['password', 'confirm', 'email', 'name'] });
  const [passkey, setPasskey] = useState(false);
  return (
    <form className="stack" noValidate onSubmit={handleSubmit((values) => onSubmit(values, { passkey }))}>
      <div className="pair">
        <Field
          control={control}
          name="name"
          label={t('setup.admin.name')}
          placeholder={t('setup.admin.namePlaceholder')}
          autoComplete="name"
          maxLength={100}
          large
        />
        <Field
          control={control}
          name="email"
          label={t('field.email')}
          type="email"
          placeholder={t('setup.admin.emailPlaceholder')}
          autoComplete="username"
          maxLength={254}
          large
        />
      </div>
      <div className="pair">
        <Field
          control={control}
          name="password"
          label={t('field.masterPassword')}
          type="password"
          autoComplete="new-password"
          large
          below={<StrengthMeter password={password} about={[email, name]} />}
          hint={t('setup.admin.passwordHint')}
          placeholder={t('ph.newPassword')}
        />
        <Field
          control={control}
          name="confirm"
          label={t('setup.admin.confirm')}
          type="password"
          autoComplete="new-password"
          large
          hint={confirm && confirm === password ? t('setup.admin.match') : undefined}
          placeholder={t('ph.again')}
        />
      </div>
      <Checkbox className="check" isSelected={passkey} onChange={setPasskey}>
        <span className="box">
          <Icon name="check" />
        </span>
        <span>
          <span className="t">{t('setup.admin.passkey')}</span>
          <span className="hint">{t('setup.admin.passkeyHint')}</span>
        </span>
      </Checkbox>
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      <KeysNotice />
      <Button type="submit" variant="primary" size="large" block isDisabled={pending}>
        {pending ? t('setup.admin.making') : t('setup.admin.submit')}
      </Button>
    </form>
  );
}

function KeysNotice() {
  const t = useT();
  return (
    <section className="notice" aria-labelledby="h-keys">
      <Icon name="shield" />
      <div className="stack">
        <h2 id="h-keys">{t('setup.admin.keys.title')}</h2>
        <p>{t('setup.admin.keys.body')}</p>
      </div>
    </section>
  );
}

export default function SetupAdmin() {
  const t = useT();
  const navigate = useNavigate();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ReturnType<typeof describeError>>();
  // What was typed, while the sheet of the new account's Secret Key is up.
  const [sheet, setSheet] = useState<{ values: SetupAdminValues; options: { passkey: boolean }; key: string }>();
  // One key per address: a second try shows the sheet that was already saved.
  const made = useRef(new Map<string, string>());

  async function showSheet(values: SetupAdminValues, options: { passkey: boolean }) {
    setPending(true);
    setError(undefined);
    try {
      const email = values.email.trim().toLowerCase();
      const key = made.current.get(email) ?? (await keyToMake(vaultCrypto, email));
      made.current.set(email, key);
      setSheet({ values, options, key });
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setPending(false);
    }
  }

  async function make(values: SetupAdminValues, options: { passkey: boolean }, secretKey: string) {
    const grant = setupMemory.get().grant;
    if (!grant) {
      await navigate({ to: '/setup' });
      return;
    }
    setPending(true);
    setError(undefined);
    try {
      const email = values.email.trim();
      const registered = await registerAccount(
        { api, crypto: vaultCrypto, features: serverFeatures },
        { email, name: values.name.trim(), password: values.password, secretKey, setupGrant: grant },
      );
      setupMemory.set({ adminName: values.name.trim(), adminEmail: email, wantPasskey: options.passkey });
      // The first admin is signed in at once: the next step enrols two-step login, which needs
      // tokens. The sign-in takes ownership of the master key and wipes it when done.
      const signIn = createSignIn({
        api,
        securityKey: createSecurityKeyStepApi(api),
        crypto: vaultCrypto,
        session,
        device: thisDevice,
      });
      await signIn.start(
        email,
        registered.masterKey,
        registered.wrappedRootKey,
        registered.sealedPrivateKeys,
        registered.twoSkd,
      );
      // The server gets the key's copy for the other devices now that the vault is open.
      await syncInBrowser().catch(() => undefined);
      // The server is no longer waiting for an admin; the route guard must not read the old answer.
      await queryClient.invalidateQueries({ queryKey: ['config'] });
      await navigate({ to: '/setup/two-step' });
    } catch (caught) {
      setError(describeError(caught));
      // Back to the form, which says why.
      setSheet(undefined);
    } finally {
      setPending(false);
    }
  }

  return (
    <AuthPage badge="setup" width={560}>
      <SetupSteps current={2} />
      <div>
        <h1>{t('setup.admin.title')}</h1>
        <p className="lede">{t('setup.admin.lede')}</p>
      </div>
      {sheet ? (
        <EmergencySheet
          email={sheet.values.email.trim()}
          secretKey={sheet.key}
          busy={pending}
          doneLabel={t(pending ? 'setup.admin.making' : 'setup.admin.submit')}
          onDone={() => void make(sheet.values, sheet.options, sheet.key)}
          onCancel={() => setSheet(undefined)}
        />
      ) : null}
      {/* Kept while the sheet is up, so that going back keeps what was typed. */}
      <div hidden={sheet !== undefined}>
        <SetupAdminForm onSubmit={(values, options) => void showSheet(values, options)} pending={pending} error={error} />
      </div>
      <div className="actions">
        <Link to="/setup" className={buttonClass({ size: 'large' })}>
          {t('action.back')}
        </Link>
      </div>
    </AuthPage>
  );
}
