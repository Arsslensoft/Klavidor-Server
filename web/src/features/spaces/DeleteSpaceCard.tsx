import { useEffect, useRef, useState } from 'react';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { reveal } from '@/ui/reveal';
import { TextInput } from '../account/controls';
import type { Described } from '../account/errors';
import { FreshProofFields, type ProofNeeds, useFreshProof } from '../account/FreshProof';
import type { KeyProof, StepProof } from '../account/ProofInput';
import { ProofAgain } from '../account/proofMail';
import { confirmsSpace, shortId } from './deleteSpaceModel';

export interface DeleteSpaceProps extends ProofNeeds {
  spaceId: string;
  /** The space's name; null where it can't be read here. */
  name: string | null;
  email: string;
  keyProof?: KeyProof | undefined;
  /** False until it is read how this account proves itself: nothing is mailed or asked before that. */
  known: boolean;
  busy: boolean;
  error?: Described | undefined;
  actions: {
    /** The form was opened or put away. */
    opened: (open: boolean) => void;
    /** Mails the one-time code that proves the owner. */
    askProof: () => Promise<boolean>;
    /** True when the space is gone. `proof` only with a second step or without a password. */
    erase: (typed: string, password: string, proof?: StepProof, secretKey?: string) => Promise<boolean>;
  };
}

/** The danger zone of a space: type its name, prove it is you, and it is deleted for everyone. */
export function DeleteSpaceCard({
  spaceId,
  name,
  email,
  secondStep,
  usesSecretKey = false,
  passwordless,
  known,
  busy,
  error,
  keyProof,
  actions,
}: DeleteSpaceProps) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState('');
  const entry = useFreshProof({ secondStep, usesSecretKey, passwordless });
  const { mails } = entry;
  const ready = known && confirmsSpace(typed, name, spaceId) && entry.ready;
  const readable = name?.trim();

  // How the account proves itself is only read once the form is open: a code is mailed after that.
  const asked = useRef(false);
  useEffect(() => {
    if (!open) asked.current = false;
    else if (known && mails && !asked.current) {
      asked.current = true;
      void actions.askProof();
    }
  }, [open, known, mails, actions]);

  function show(next: boolean): void {
    setTyped('');
    entry.clear();
    setOpen(next);
    actions.opened(next);
  }

  return (
    <section className="card" aria-labelledby="h-delete-space">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-delete-space">{t('space.delete.title')}</h2>
          <p className="hint">{t('space.delete.hint')}</p>
        </div>
        {!open ? (
          <Button size="small" variant="danger" onPress={() => show(true)}>
            {t('space.delete.start')}
          </Button>
        ) : null}
      </div>
      {open ? (
        <form
          ref={reveal}
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            if (busy || !ready) return;
            const { password, secretKey, given } = entry;
            const submitted =
              usesSecretKey && !passwordless
                ? actions.erase(typed, password, given, secretKey)
                : actions.erase(typed, passwordless ? '' : password, given);
            // The name stays typed either way; a failure is said below.
            void submitted.then((done) => {
              if (done) entry.clear();
              else entry.failed();
            });
          }}
        >
          <Notice tone="warn">{t('space.delete.warn')}</Notice>
          <TextInput
            label={readable ? t('space.delete.type', { name: readable }) : t('space.delete.typeId', { id: shortId(spaceId) })}
            value={typed}
            onChange={setTyped}
            required
            placeholder={readable ?? shortId(spaceId)}
          />
          {known ? (
            <FreshProofFields
              entry={entry}
              email={email}
              usesSecretKey={usesSecretKey}
              passwordless={passwordless}
              keyProof={keyProof}
              busy={busy}
            />
          ) : null}
          {error ? (
            <Notice tone="error" live>
              <p>{t(error.id, error.values)}</p>
            </Notice>
          ) : null}
          <div className="actions">
            <Button type="submit" variant="danger" isDisabled={busy || !ready}>
              {t('space.delete.confirm')}
            </Button>
            {mails ? <ProofAgain busy={busy} onPress={() => void actions.askProof()} /> : null}
            <Button isDisabled={busy} onPress={() => show(false)}>
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}
