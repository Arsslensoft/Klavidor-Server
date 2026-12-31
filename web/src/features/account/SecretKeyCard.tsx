// The account's Secret Key on the Security page: add one to an account that has the password alone,
// make one for an account with no password (a passkey needs it to open the vault), or look at the
// emergency sheet again.
import { type FormEvent, useState } from 'react';
import { EmergencySheet } from '@/features/secretKey/EmergencySheet';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { focusStep } from '@/ui/reveal';
import { TextInput } from './controls';
import type { Passwordless } from './passwordless';
import { type KeyProof, ProofInput, type StepProof, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';

export interface SecretKeyCardProps {
  email: string;
  /**
   * `add`: the master password is the only secret. `make`: no password and no key yet. `show`: the
   * account has a key.
   */
  state: 'add' | 'make' | 'show';
  /** The account's `secretKeyVersion`: 0 is none, 1 the older 128-bit key, 2 the current one. */
  version?: number | undefined;
  /** A second step is on, so a fresh proof is asked beside the password. */
  secondStep: boolean;
  /** Set for an account with no master password: how it proves itself instead. */
  passwordless?: Passwordless | undefined;
  keyProof?: KeyProof | undefined;
  busy: boolean;
  actions: {
    /** Mails the one-time code that proves the owner. */
    askProof: () => Promise<boolean>;
    newKey: () => Promise<string | undefined>;
    add: (password: string, secretKey: string, proof?: StepProof) => Promise<boolean>;
    make: (secretKey: string) => Promise<boolean>;
    /**
     * The account's key once the owner has proven themselves; undefined when not. `differsHere`: this
     * browser has another key saved.
     */
    look: (password: string | undefined, proof?: StepProof) => Promise<{ key: string; differsHere: boolean } | undefined>;
    /** Saves the account's key in this browser, in place of another. */
    useHere: (key: string) => Promise<boolean>;
  };
  /** Leads to the vault key's replacement, offered once a key was added. */
  replaceKey?: (() => void) | undefined;
}

type Step =
  | { at: 'idle' }
  /** Adding: what to do on the other devices first. */
  | { at: 'warn' }
  | { at: 'sheet'; key: string }
  /** Adding: the password, once the sheet is kept. */
  | { at: 'confirm'; key: string }
  /** Looking again: the password first. */
  | { at: 'ask' }
  | { at: 'view'; key: string; differsHere: boolean };

export function SecretKeyCard({
  email,
  state,
  version,
  secondStep,
  passwordless,
  keyProof,
  busy,
  actions,
  replaceKey,
}: SecretKeyCardProps) {
  const t = useT();
  const [step, setStep] = useState<Step>({ at: 'idle' });
  const [password, setPassword] = useState('');
  const [proof, setProof] = useState<StepProof>('');
  const [done, setDone] = useState<'added' | 'made'>();
  const mails = secondStep && !passwordless;
  // Only beside a master password: an account without one has no password to guess.
  const older = state === 'show' && version === 1 && !passwordless;
  const weaker = older || (state === 'add' && version === 0);

  function close() {
    setStep({ at: 'idle' });
    setPassword('');
    setProof('');
  }

  async function makeKey(next: (key: string) => Step) {
    const key = await actions.newKey();
    if (key !== undefined) setStep(next(key));
  }

  async function open() {
    setDone(undefined);
    if (state === 'add') return setStep({ at: 'warn' });
    if (state === 'make') return makeKey((key) => ({ at: 'sheet', key }));
    if (!passwordless) return setStep({ at: 'ask' });
    let answer: StepProof | undefined;
    if (passwordless === 'key') {
      answer = await keyProof?.();
      if (answer === undefined) return;
    }
    const found = await actions.look(undefined, answer);
    if (found) setStep({ at: 'view', key: found.key, differsHere: found.differsHere });
  }

  async function add(event: FormEvent, key: string) {
    event.preventDefault();
    if (busy || password === '' || (secondStep && proofBlank(proof))) return;
    const added = await actions.add(password, key, secondStep ? proofValue(proof) : undefined);
    // A proof works once, whether the change went through or not.
    setProof('');
    if (!added) return;
    close();
    setDone('added');
  }

  async function look(event: FormEvent) {
    event.preventDefault();
    if (busy || password === '') return;
    const found = await actions.look(password);
    if (!found) return;
    setPassword('');
    setStep({ at: 'view', key: found.key, differsHere: found.differsHere });
  }

  async function useHere(key: string) {
    if (await actions.useHere(key)) setStep({ at: 'view', key, differsHere: false });
  }

  async function sheetDone(key: string) {
    if (state !== 'make') return setStep({ at: 'confirm', key });
    if (!(await actions.make(key))) return;
    close();
    setDone('made');
  }

  return (
    <section className="card pad" aria-labelledby="h-secret-key">
      <h2 id="h-secret-key">{t('secretKey.card.title')}</h2>
      <p className="hint">
        {t(
          state === 'add'
            ? 'secretKey.card.add.hint'
            : state === 'make'
              ? 'secretKey.card.make.hint'
              : passwordless
                ? 'secretKey.card.hasNoPassword'
                : 'secretKey.card.has',
        )}
      </p>
      {done ? (
        <Notice icon="check" live>
          <p>{t(done === 'added' ? 'secretKey.card.added' : 'secretKey.card.made')}</p>
        </Notice>
      ) : null}
      {weaker && !done && step.at === 'idle' ? (
        <Notice>
          <p>{t('secretKey.card.stronger')}</p>
          {/* A key can't be swapped by itself: replacing the vault key makes a new one. */}
          {older && replaceKey ? (
            <div>
              <Button size="small" onPress={replaceKey}>
                {t('passkey.note.replace')}
              </Button>
            </div>
          ) : null}
        </Notice>
      ) : null}
      {done === 'added' && replaceKey ? (
        <Notice tone="warn">
          <p>{t('secretKey.card.added.replace')}</p>
          <div>
            <Button size="small" onPress={replaceKey}>
              {t('passkey.note.replace')}
            </Button>
          </div>
        </Notice>
      ) : null}
      {step.at === 'idle' ? (
        <div className="actions">
          <Button isDisabled={busy || (state === 'show' && passwordless === 'key' && !keyProof)} onPress={() => void open()}>
            {t(
              state === 'add'
                ? 'secretKey.card.add.open'
                : state === 'make'
                  ? 'secretKey.card.make.open'
                  : 'secretKey.card.show',
            )}
          </Button>
        </div>
      ) : null}
      {step.at === 'warn' ? (
        <div className="stack">
          <div ref={focusStep} tabIndex={-1}>
            <Notice tone="warn">{t('secretKey.card.add.warning')}</Notice>
          </div>
          <div className="actions">
            <Button
              variant="primary"
              isDisabled={busy}
              onPress={() =>
                void makeKey((key) => ({ at: 'sheet', key })).then(() => {
                  if (mails) void actions.askProof();
                })
              }
            >
              {t('secretKey.card.add.continue')}
            </Button>
            <Button isDisabled={busy} onPress={close}>
              {t('action.cancel')}
            </Button>
          </div>
        </div>
      ) : null}
      {step.at === 'sheet' ? (
        <EmergencySheet
          email={email}
          secretKey={step.key}
          busy={busy}
          doneLabel={t('secretKey.sheet.continue')}
          onDone={() => void sheetDone(step.key)}
          onCancel={close}
        />
      ) : null}
      {step.at === 'confirm' ? (
        <form className="stack" onSubmit={(event) => void add(event, step.key)} noValidate>
          <p ref={focusStep} tabIndex={-1}>
            {t('secretKey.card.add.confirmHint')}
          </p>
          <TextInput
            label={t('security.delete.password')}
            type="password"
            value={password}
            onChange={setPassword}
            required
            placeholder={t('ph.masterPassword')}
          />
          {mails ? (
            <>
              <ProofHint sent="security.kit.proofSent" />
              <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} />
            </>
          ) : null}
          <div className="actions">
            <Button
              type="submit"
              variant="primary"
              isDisabled={busy || password === '' || (secondStep && proofBlank(proof))}
            >
              {t('secretKey.card.add.confirm')}
            </Button>
            {mails ? <ProofAgain busy={busy} onPress={() => void actions.askProof()} /> : null}
            <Button isDisabled={busy} onPress={close}>
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
      {step.at === 'ask' ? (
        <form className="stack" onSubmit={(event) => void look(event)} noValidate>
          <p ref={focusStep} tabIndex={-1}>
            {t('secretKey.card.show.hint')}
          </p>
          <TextInput
            label={t('security.delete.password')}
            type="password"
            value={password}
            onChange={setPassword}
            required
            placeholder={t('ph.masterPassword')}
          />
          <div className="actions">
            <Button type="submit" variant="primary" isDisabled={busy || password === ''}>
              {t('secretKey.card.show.confirm')}
            </Button>
            <Button isDisabled={busy} onPress={close}>
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
      {step.at === 'view' && step.differsHere ? (
        <div className="stack">
          <Notice tone="warn" live>
            <p>{t('secretKey.card.differs')}</p>
          </Notice>
          <div className="actions">
            <Button isDisabled={busy} onPress={() => void useHere(step.key)}>
              {t('secretKey.card.useHere')}
            </Button>
          </div>
        </div>
      ) : null}
      {step.at === 'view' ? (
        <EmergencySheet
          email={email}
          secretKey={step.key}
          confirm={false}
          doneLabel={t('secretKey.card.close')}
          onDone={close}
        />
      ) : null}
    </section>
  );
}
