// The signed-only flag of the account's own vault: turning it on, and turning it off with the
// password again. No React in here, so it is tested with fakes.
import type { OwnerSigningApi } from '@/api/ownerSigning';
import { type Passwordless, passwordlessReady } from './passwordless';
import type { StepProof } from './ProofInput';
import { type ReauthDeps, reauthenticate } from './reauth';

export interface SignedWritesDeps extends ReauthDeps {
  api: Pick<OwnerSigningApi, 'require' | 'clear'> & ReauthDeps['api'];
}

/** The owner of the account's own vault, as the server names it. */
export const ownVault = (userId: string) => `user:${userId}`;

/** What this browser accepted of an owner without a signature that checks, and can write again. */
export interface UnsignedItems {
  /** After a full read of the vault: the items of `owner` taken in without such a signature. */
  list(owner: string): Promise<Array<{ name: string; write: () => Promise<unknown> }>>;
}

/** Signed writes only was not turned on: these items could not be written again, signed. */
export class SignedWritesLeft extends Error {
  constructor(readonly names: string[]) {
    super('some items have no signature and could not be written again');
    this.name = 'SignedWritesLeft';
  }
}

/**
 * Writes again, signed, every item of `owner` this browser accepted without a signature, then asks
 * that the owner take signed writes only: with the flag on they would be held by every browser that
 * reads them anew. While one is left, the flag stays off.
 */
export async function requireSignedOnly(
  api: { require: (owner: string) => Promise<unknown> },
  owner: string,
  items?: UnsignedItems,
): Promise<void> {
  const left: string[] = [];
  for (const item of (await items?.list(owner)) ?? []) {
    try {
      await item.write();
    } catch {
      left.push(item.name);
    }
  }
  if (left.length > 0) throw new SignedWritesLeft(left);
  await api.require(owner);
}

/** Asks that the account's own vault take signed writes only. */
export function requireSignedWrites(
  deps: Pick<SignedWritesDeps, 'api'>,
  userId: string,
  items?: UnsignedItems,
): Promise<void> {
  return requireSignedOnly(deps.api, ownVault(userId), items);
}

/**
 * Takes the flag off: the password again and, with a second step on, a fresh proof, or without a
 * password as `passwordless` says. False, with nothing sent, when what that takes is missing.
 */
export async function clearSignedWrites(
  deps: SignedWritesDeps,
  input: {
    userId: string;
    email: string;
    password: string;
    secretKey?: string | undefined;
    proof?: StepProof | undefined;
    secondStep: boolean;
    passwordless?: Passwordless | undefined;
  },
): Promise<boolean> {
  const proof = typeof input.proof === 'string' ? input.proof.trim() : input.proof;
  if (input.passwordless) {
    if (!passwordlessReady(input.passwordless, proof)) return false;
    await deps.api.clear(ownVault(input.userId), undefined, input.passwordless === 'key' ? proof : undefined);
    return true;
  }
  if (input.password === '' || (input.secondStep && (proof === undefined || proof === ''))) return false;
  const password = await reauthenticate(deps, input.email, input.password, input.secretKey);
  await deps.api.clear(ownVault(input.userId), password, input.secondStep ? proof : undefined);
  return true;
}
