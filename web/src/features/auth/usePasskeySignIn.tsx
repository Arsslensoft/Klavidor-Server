// The browser's own wiring of a passkey sign-in, for the two screens that offer one, with the
// dialogs it may open.
import { type ReactNode, useEffect, useRef, useState } from 'react';
import { createPasskeySignInApi, createPasskeysApi } from '@/api/passkeys';
import { createProfileApi } from '@/api/profile';
import { api, session } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { serverFeatures } from '@/features/secretKey/browser';
import { thisDevice } from '@/lib/device';
import { assertWithPasskeyAndPrf } from '@/lib/passkey';
import { ComparePrompt, OlderCopyPrompt, SecretKeyPrompt } from './PasskeyPrompts';
import { passkeyNotes } from './passkeyNotes';
import { type PasskeyPrompts, type PasskeySignInResult, signInWithPasskey } from './passkeySignIn';

const passkeyApi = createPasskeySignInApi(api);
const passkeysApi = createPasskeysApi(api);
const profileApi = createProfileApi(api);

type Asking =
  | { what: 'key'; wrong: boolean; answer: (given: { text: string; shared: boolean } | undefined) => void }
  | { what: 'older'; answer: (look: boolean) => void }
  | { what: 'fingerprint'; fingerprint: string; noPassword: boolean; answer: (same: boolean | 'uncompared') => void };

export function usePasskeySignIn(): {
  signIn: (email: string) => Promise<PasskeySignInResult>;
  dialog: ReactNode;
} {
  const [asking, setAsking] = useState<Asking>();

  // A screen that goes away with a question open answers it "no": the sign-in then ends, and
  // nothing is left open behind it.
  const refuse = useRef<() => void>(undefined);
  const gone = useRef(false);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
      refuse.current?.();
    };
  }, []);

  function ask<T>(no: T, question: (answer: (given: T) => void) => Asking): Promise<T> {
    return new Promise((resolve) => {
      if (gone.current) {
        resolve(no);
        return;
      }
      const answer = (given: T) => {
        refuse.current = undefined;
        setAsking(undefined);
        resolve(given);
      };
      refuse.current = () => answer(no);
      setAsking(question(answer));
    });
  }

  const prompts: PasskeyPrompts = {
    secretKey: (wrong) =>
      ask<{ text: string; shared: boolean } | undefined>(undefined, (answer) => ({ what: 'key', wrong, answer })),
    compare: async (fingerprint) => {
      // With a master password there is another way in, so going on unchecked is not offered.
      const noPassword = await profileApi.get().then(
        (profile) => profile.hasPassword === false,
        () => false,
      );
      return ask<boolean | 'uncompared'>(false, (answer) => ({ what: 'fingerprint', fingerprint, noPassword, answer }));
    },
    useOlder: () => ask<boolean>(false, (answer) => ({ what: 'older', answer })),
  };

  async function signIn(email: string): Promise<PasskeySignInResult> {
    const result = await signInWithPasskey(
      {
        passkeys: passkeyApi,
        api,
        crypto: vaultCrypto,
        session,
        device: thisDevice,
        assert: assertWithPasskeyAndPrf,
        prompts,
        address: () => profileApi.get().then((profile) => profile.email),
        replace: (id, wrap) => passkeysApi.putPrf(id, wrap),
        features: serverFeatures,
      },
      email,
    );
    passkeyNotes.setNotOpened(result.status === 'needs-password' ? result.reason : undefined);
    if (result.status === 'unlocked' && result.renewed !== undefined) {
      passkeyNotes.setOldCopy(result.uncompared ? 'uncompared' : result.renewed ? 'renewed' : 'kept');
    }
    return result;
  }

  const dialog =
    asking?.what === 'key' ? (
      <SecretKeyPrompt
        key={String(asking.wrong)}
        wrong={asking.wrong}
        onGive={asking.answer}
        onSkip={() => asking.answer(undefined)}
      />
    ) : asking?.what === 'fingerprint' ? (
      <ComparePrompt
        key={asking.fingerprint}
        fingerprint={asking.fingerprint}
        mayGoWithout={asking.noPassword}
        onAnswer={asking.answer}
      />
    ) : asking?.what === 'older' ? (
      <OlderCopyPrompt onAnswer={asking.answer} />
    ) : null;

  return { signIn, dialog };
}
