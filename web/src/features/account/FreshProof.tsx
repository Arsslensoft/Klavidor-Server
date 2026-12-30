// "Prove it is you", on a card that deletes something for good: the master password (with the Secret
// Key where it is asked) or, with none, a key or single sign-on, and the second step where one is on.
import { useState } from 'react';
import { SharedComputerCheck } from '@/features/secretKey/SharedComputerCheck';
import { useT } from '@/i18n';
import '@/i18n/account';
import { TextInput } from './controls';
import { type KeyProof, ProofInput, type StepProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofHint } from './proofMail';
import { type Passwordless, passwordlessReady } from './passwordless';
import { PasswordlessProof } from './PasswordlessProof';

export interface ProofNeeds {
  /** A second step is on, so a fresh proof is asked beside the password. */
  secondStep: boolean;
  /** Whether the account uses a 2SKD Secret Key beside its master password. */
  usesSecretKey?: boolean | undefined;
  /** Set for an account with no master password: how it proves itself instead. */
  passwordless?: Passwordless | undefined;
}

/** What has been entered to prove it, and whether that is enough to ask the server. */
export function useFreshProof({ secondStep, usesSecretKey = false, passwordless }: ProofNeeds) {
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [proof, setProof] = useState<StepProof>('');
  /** Whether a code is mailed for this. */
  const mails = secondStep && !passwordless;
  const ready = passwordless
    ? passwordlessReady(passwordless, proof)
    : password !== '' && (!usesSecretKey || secretKey.trim() !== '') && (!secondStep || !proofBlank(proof));
  return {
    password,
    secretKey,
    proof,
    mails,
    ready,
    /** The proof that goes with the request. */
    given: passwordless === 'key' || mails ? proofValue(proof) : undefined,
    setPassword,
    setSecretKey,
    setProof,
    clear: () => {
      setPassword('');
      setSecretKey('');
      setProof('');
    },
    // A security key's answer works once, so it is not kept for another try.
    failed: () => setProof(keepAfterFailure),
  };
}

export function FreshProofFields({
  entry,
  email,
  usesSecretKey = false,
  passwordless,
  keyProof,
  busy,
}: Omit<ProofNeeds, 'secondStep'> & {
  entry: ReturnType<typeof useFreshProof>;
  email: string;
  keyProof: KeyProof | undefined;
  busy: boolean;
}) {
  const t = useT();
  return (
    <>
      {passwordless ? (
        <PasswordlessProof kind={passwordless} value={entry.proof} onChange={entry.setProof} keyProof={keyProof} busy={busy} />
      ) : (
        <TextInput label={t('security.delete.password')} type="password" value={entry.password} onChange={entry.setPassword} required placeholder={t('ph.masterPassword')} />
      )}
      {usesSecretKey && !passwordless ? (
        <>
          <TextInput
            label={t('password.secretKeyLabel')}
            hint={t('password.secretKeyHint')}
            value={entry.secretKey}
            onChange={entry.setSecretKey}
            mono
            required
            placeholder={t('ph.secretKey')}
          />
          <SharedComputerCheck email={email} />
        </>
      ) : null}
      {entry.mails ? (
        <>
          <ProofHint sent="security.kit.proofSent" />
          <ProofInput value={entry.proof} onChange={entry.setProof} keyProof={keyProof} busy={busy} />
        </>
      ) : null}
    </>
  );
}
