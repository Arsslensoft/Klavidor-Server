// Deleting a space: what the person must type, and the calls that do it. No React in here, so it is
// tested with fakes.
import type { EraseSpaceApi } from '@/api/eraseSpace';
import { type Passwordless, passwordlessReady } from '../account/passwordless';
import type { StepProof } from '../account/ProofInput';
import { type ReauthDeps, reauthenticate } from '../account/reauth';

/** What a space is known by where its name can't be read. */
export const shortId = (spaceId: string): string => spaceId.slice(0, 8);

/** Whether what was typed is the space's name, or the start of its id where the name is `null`. */
export function confirmsSpace(typed: string, name: string | null, spaceId: string): boolean {
  const readable = name?.trim();
  if (readable) return typed.trim() === readable;
  return typed.trim().toLowerCase() === shortId(spaceId).toLowerCase();
}

export interface DeleteSpaceDeps extends ReauthDeps {
  api: Pick<EraseSpaceApi, 'erase'> & ReauthDeps['api'];
}

/** Deletes the space, proven as deleting the account is (account/deleteAccountModel.ts). */
export async function deleteSpace(
  deps: DeleteSpaceDeps,
  input: {
    spaceId: string;
    name: string | null;
    typed: string;
    email: string;
    password: string;
    secretKey?: string | undefined;
    proof?: StepProof | undefined;
    secondStep: boolean;
    passwordless?: Passwordless | undefined;
  },
): Promise<boolean> {
  const proof = typeof input.proof === 'string' ? input.proof.trim() : input.proof;
  if (!confirmsSpace(input.typed, input.name, input.spaceId)) return false;
  if (input.passwordless) {
    if (!passwordlessReady(input.passwordless, proof)) return false;
    await deps.api.erase(input.spaceId, undefined, input.passwordless === 'key' ? proof : undefined);
    return true;
  }
  if (input.password === '') return false;
  if (input.secondStep && (proof === undefined || proof === '')) return false;
  const password = await reauthenticate(deps, input.email, input.password, input.secretKey);
  await deps.api.erase(input.spaceId, password, input.secondStep ? proof : undefined);
  return true;
}
