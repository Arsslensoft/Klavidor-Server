import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { createRecoveryKitApi } from '@/api/recoveryKit';
import { api, session } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { describeKitError } from './errors';
import type { RecoveryKitProps } from './RecoveryKitCard';
import { type PendingKit, confirmsPiece, keepKit, makeKit } from './recoveryKitModel';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import { useCanMail, useWireProof } from './useWireProof';

const kitApi = createRecoveryKitApi(api);

/** The Recovery Kit row of Account security: what the server holds, and the steps that change it. */
export function useRecoveryKit(secondStepOn: boolean, hasPassword?: boolean, takesProof = false) {
  const queryClient = useQueryClient();
  const kit = useQuery({ queryKey: ['security', 'recovery-kit'], queryFn: () => kitApi.show() });
  const { run, pending, error, clearError } = useRun(describeKitError);
  const keyProof = useKeyProof(run);
  const wire = useWireProof();
  const canMail = useCanMail();
  const [making, setMaking] = useState<PendingKit | null>(null);
  const [mismatch, setMismatch] = useState(false);

  // A server with `approval-proof` asks a proof for the first kit too, of an account that has
  // anything to prove with; an account with nothing relies on a sign-in of the last few minutes.
  const firstProof = takesProof && !(hasPassword === false && !secondStepOn && keyProof === undefined);

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['security', 'recovery-kit'] });

  const props: RecoveryKitProps = {
    kit: kit.isPending ? undefined : (kit.data ?? null),
    making: making ? { pieces: making.pieces, mismatch } : null,
    busy: pending,
    secondStepOn,
    hasPassword,
    keyProof,
    firstProof,
    actions: {
      start: async () => {
        setMismatch(false);
        const made = await run(() => makeKit(vaultCrypto, session.getState().userId ?? undefined));
        if (made) setMaking(made);
      },
      cancel: () => {
        setMaking(null);
        setMismatch(false);
        clearError();
      },
      // Mail may be off or out of reach: then the master password, an authenticator code or the
      // recovery code is the proof, so a failed request is not an error on the screen.
      askProof: () =>
        canMail
          ? kitApi
              .proofRequest()
              .then(() => true)
              .catch(() => false)
          : Promise.resolve(false),
      // The confirmation is the person typing a piece back; only then does the server get the kit.
      confirm: async (typed, proof) => {
        if (!making) return false;
        if (!confirmsPiece(making, typed)) {
          setMismatch(true);
          return false;
        }
        setMismatch(false);
        const first = !kit.data;
        const kept = await run(async () => {
          // The proof is made before the keys are held: a security key is waited for in it.
          const wired = proof === undefined ? undefined : await wire(proof);
          const { userId, email } = session.getState();
          return keepKit(kitApi, making, wired, first, userId ?? undefined, email ? { email } : undefined);
        });
        await refresh();
        if (kept) setMaking(null);
        return kept !== undefined;
      },
      remove: async (proof) => {
        const done = await run(async () => kitApi.remove(await wire(proof)).then(() => true));
        await refresh();
        return done === true;
      },
    },
  };
  return { props, error };
}
