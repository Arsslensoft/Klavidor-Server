// A passkey that opens the vault keeps a wrap of the account's root key: it is made, and sent, only
// with the account's current keys held (local/gate.ts).
import type { RegisterPasskeyDeps } from '@/lib/webauthn';
import { withKeys } from '@/local/gate';

/** The calls that wrap the root key for a passkey, by the start of their names, whatever their version. */
const WRAPS = 'prfWrapRoot';

/** The crypto calls as they are, but what wraps the root key for a passkey goes through the gate. */
export function gatedPrf<T extends object>(account: string | undefined, crypto: T): T {
  const gated = Object.entries(crypto).map(([name, call]: [string, unknown]) => {
    if (!name.startsWith(WRAPS) || typeof call !== 'function') return [name, call];
    const wrap = call as (...args: unknown[]) => Promise<unknown>;
    return [name, (...args: unknown[]) => withKeys(account, () => wrap.apply(crypto, args))];
  });
  return Object.fromEntries(gated) as T;
}

/** What adds a passkey, with the wrap made and stored behind the same gate. */
export function gatedPasskeyDeps(
  account: string | undefined,
  passkeys: RegisterPasskeyDeps['passkeys'],
  crypto: RegisterPasskeyDeps['crypto'],
  /** The account's Secret Key, where a copy of the vault key can be stored. */
  secretKey?: () => Promise<string | undefined>,
): RegisterPasskeyDeps {
  return {
    passkeys: {
      creationOptions: () => passkeys.creationOptions(),
      register: (...args) => withKeys(account, () => passkeys.register(...args)),
    },
    crypto: gatedPrf(account, crypto),
    ...(secretKey ? { secretKey } : {}),
  };
}
