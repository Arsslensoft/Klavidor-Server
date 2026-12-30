import { useState } from 'react';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { reveal } from '@/ui/reveal';
import { TextInput } from './controls';
import { FreshProofFields, useFreshProof } from './FreshProof';
import type { KeyProof, StepProof } from './ProofInput';
import { ProofAgain } from './proofMail';
import { confirmsEmail } from './deleteAccountModel';
import type { Passwordless } from './passwordless';

export interface DeleteAccountProps {
  email: string;
  /** A second step is on, so a fresh proof is asked beside the password. */
  secondStep: boolean;
  /** Whether the account uses a 2SKD Secret Key beside its master password. */
  usesSecretKey?: boolean;
  /** Set for an account with no master password: how it proves itself instead. */
  passwordless?: Passwordless | undefined;
  /** Answers the second step's proof with a security key or passkey; undefined when the account has none. */
  keyProof?: KeyProof | undefined;
  busy: boolean;
  actions: {
    /** Mails the one-time code that proves the owner. */
    askProof: () => Promise<boolean>;
    /** Erases the account and signs out; true when it is done. `proof` only with a second step. */
    erase: (typed: string, password: string, proof?: StepProof, secretKey?: string) => Promise<boolean>;
  };
}

/** The danger zone: type your address, prove it is you, and the account and its data are erased. */
export function DeleteAccountCard({
  email,
  secondStep,
  usesSecretKey = false,
  passwordless,
  busy,
  keyProof,
  actions,
}: DeleteAccountProps) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState('');
  const entry = useFreshProof({ secondStep, usesSecretKey, passwordless });
  const { password, secretKey, mails, given } = entry;
  const ready = confirmsEmail(typed, email) && entry.ready;

  return (
    <section className="card" aria-labelledby="h-delete">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-delete">{t('security.delete.title')}</h2>
          <p className="hint">{t('security.delete.hint')}</p>
        </div>
        {!open ? (
          <Button
            size="small"
            variant="danger"
            isDisabled={busy}
            onPress={() => {
              setTyped('');
              entry.clear();
              setOpen(true);
              if (mails) void actions.askProof();
            }}
          >
            {t('security.delete.start')}
          </Button>
        ) : null}
      </div>
      {open ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            if (!ready) return;
            const submitted =
              usesSecretKey && !passwordless
                ? actions.erase(typed, password, given, secretKey)
                : actions.erase(typed, passwordless ? '' : password, given);
            void submitted.then((done) => {
              if (done) entry.clear();
              else entry.failed();
            });
          }}
        >
          <Notice tone="warn">{t('security.delete.warn')}</Notice>
          <p className="hint">{t('security.delete.spaces')}</p>
          <TextInput label={t('security.delete.type', { email })} value={typed} onChange={setTyped} required placeholder={email} />
          <FreshProofFields
            entry={entry}
            email={email}
            usesSecretKey={usesSecretKey}
            passwordless={passwordless}
            keyProof={keyProof}
            busy={busy}
          />
          <div className="actions">
            <Button type="submit" variant="danger" isDisabled={busy || !ready}>
              {t('security.delete.confirm')}
            </Button>
            {mails ? (
              <ProofAgain busy={busy} onPress={() => void actions.askProof()} />
            ) : null}
            <Button
              isDisabled={busy}
              onPress={() => {
                setOpen(false);
                entry.clear();
              }}
            >
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}
