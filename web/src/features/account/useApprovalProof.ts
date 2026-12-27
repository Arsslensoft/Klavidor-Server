// The fresh proof that approving a sign-in, or turning a way in back on, takes: what the account can
// give it with. A server without `approval-proof` takes none and refuses the field.
import { useQuery } from '@tanstack/react-query';
import { createEraseAccountApi } from '@/api/eraseAccount';
import { createProfileApi } from '@/api/profile';
import { api, configQuery } from '@/app/services';
import type { ApprovalProof } from './ApprovalCard';
import { useKeyProof } from './useKeyProof';
import type { useRun } from './useRun';
import { asksForSecretKey, useSecretKeyState } from './useSecretKeyCard';
import { useCanMail, useWireProof } from './useWireProof';

const profileApi = createProfileApi(api);
const eraseApi = createEraseAccountApi(api);

export function useApprovalProof(run: ReturnType<typeof useRun>['run']) {
  const config = useQuery(configQuery);
  const profile = useQuery({ queryKey: ['profile'], queryFn: () => profileApi.get(), staleTime: 60_000 });
  const keyProof = useKeyProof(run);
  const canMail = useCanMail();
  const wire = useWireProof();
  const takesProof = config.data?.features?.includes('approval-proof') === true;
  // Until the profile is read, a second step is assumed: the password is then not offered.
  const secondStepOn = profile.data?.twoStep !== false;
  const hasPassword = profile.data?.hasPassword;
  const secretKeyState = useSecretKeyState(profile.data?.email ?? '', hasPassword);
  // Nothing to prove with: the server then wants a sign-in of the last few minutes and no proof.
  const nothing = hasPassword === false && !secondStepOn && keyProof === undefined;

  const approval: ApprovalProof | undefined =
    takesProof && !nothing
      ? {
          password: !secondStepOn && hasPassword === true,
          keyOnly: !secondStepOn && hasPassword === false,
          keyProof,
          onAsk: () => {
            if (canMail && secondStepOn) void eraseApi.proofRequest().catch(() => undefined);
          },
        }
      : undefined;

  return {
    approval,
    wire,
    canMail,
    usesSecretKey: asksForSecretKey(secretKeyState.data, profile.data?.secretKeyVersion),
  };
}
