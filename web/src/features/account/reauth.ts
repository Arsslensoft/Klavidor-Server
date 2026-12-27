// Proving the password again: the master key from the server's KDF settings, then a fresh OPAQUE
// login whose last message the server checks. Shared by every change that asks the password and by
// a password given as a fresh proof. No React in here, so it is tested with fakes.
import type { PasswordProof } from '@/api/eraseAccount';
import type { Api } from '@/api/client';
import type { CryptoPort } from '@/crypto-port';
import {
  type PasswordKeyCrypto,
  type PasswordLoginOptions,
  type PreloginApi,
  passwordLogin,
} from '@/features/auth/signIn';
import type { SecretKeyStore } from '@/features/secretKey/store';
import { encodeB64 } from '@/lib/b64url';

/** What proving the password again needs: the server's KDF settings and OPAQUE login, and the worker. */
export interface ReauthDeps {
  api: PreloginApi & Pick<Api, 'opaqueStart'>;
  crypto: PasswordKeyCrypto &
    Pick<CryptoPort, 'masterKey' | 'opaqueLoginStart' | 'opaqueLoginFinish' | 'release'>;
  /** The Secret Keys this browser holds; the browser's own store by default. */
  secretKeys?: SecretKeyStore;
}

/**
 * The password again, as sign-in asks it: the master key from the server's KDF settings, the Secret
 * Key this browser holds (or the one typed, where it holds none), then the OPAQUE exchange, whose
 * last message the server checks. A wrong password fails here, in the client, as at sign-in. Every
 * key handle the check makes is handed back to the worker whatever happens: they are handles into
 * its memory, and nothing else would ever free them.
 */
export async function reauthenticate(
  deps: ReauthDeps,
  email: string,
  password: string,
  secretKey?: string,
): Promise<PasswordProof> {
  return (await proveWithKey(deps, email, password, secretKey)).proof;
}

/**
 * {@link reauthenticate}, also saying which Secret Key answered. It stays beside the proof, never in
 * it: the proof is sent to the server.
 */
export async function proveWithKey(
  deps: ReauthDeps,
  email: string,
  password: string,
  secretKey?: string,
  options?: PasswordLoginOptions,
): Promise<{ proof: PasswordProof; secretKey: string | undefined }> {
  const login = await passwordLogin(deps, email, password, secretKey, options);
  const { keys } = login;
  try {
    return {
      proof: { loginState: login.loginState, finalization: encodeB64(login.finalization) },
      secretKey: login.secretKey,
    };
  } finally {
    if (keys.opaqueKey !== keys.passwordKey) {
      await deps.crypto.release(keys.opaqueKey).catch(() => undefined);
    }
    if (keys.secretKey) await deps.crypto.release(keys.secretKey).catch(() => undefined);
    await deps.crypto.release(keys.passwordKey).catch(() => undefined);
    await deps.crypto.release(login.exportKey).catch(() => undefined);
  }
}
