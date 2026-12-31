// Makes an account in the browser: OPAQUE registration, then the key bundle, then one request that
// stores it all. The master password never leaves this function except through the worker. Every new
// account has a Secret Key, whose sheet the person has saved before this is called. Where the server
// lists `opaque2` the account is made on it (docs/opaque2-pq-spec.md, 4.12).
import { isApiError, keysMayHaveChanged } from '@/api/errors';
import type { Api } from '@/api/client';
import { checkServerKeys } from '@/crypto/opaque2';
import type { Opaque2ServerKey } from '@/crypto/types';
import type { CryptoPort, OpaqueState } from '@/crypto-port';
import { SECRET_KEY_FEATURE, type ServerFeatures, serverTakes } from '@/features/secretKey/account';
import { type SecretKeyStore, secretKeys } from '@/features/secretKey/store';
import { decodeB64, encodeB64, wipe } from '@/lib/b64url';
import { type UnsureNotes, unsureNotes } from '@/lib/unsureNotes';

/** New accounts' Argon2id settings (docs/crypto.md, "Master key"). */
export const NEW_ACCOUNT_KDF = { memoryKib: 65536, iterations: 3, parallelism: 4 } as const;

export interface RegisterDeps {
  api: Pick<Api, 'registerStart' | 'registerFinish'> &
    Partial<Pick<Api, 'prelogin' | 'registerStart2' | 'registerFinish2'>>;
  crypto: Pick<
    CryptoPort,
    | 'masterKey'
    | 'secretKeyV2Import'
    | 'derive2skdAuthSecretV3'
    | 'opaqueRegisterStart'
    | 'opaqueRegisterFinish'
    | 'newAccountSk2'
  > &
    Partial<
      Pick<CryptoPort, 'release' | 'verifyOpaque2ServerKey' | 'opaque2RegisterStart' | 'opaque2RegisterFinish'>
    >;
  /** What the server says it can do: the key's copy is sent only to one that keeps it. */
  features?: ServerFeatures | undefined;
  /** The Secret Keys this browser holds; the browser's own store by default. */
  secretKeys?: SecretKeyStore;
  /** Where an outcome this browser doesn't know is noted for the next sign-in; its own by default. */
  unsure?: UnsureNotes;
  randomBytes?: (length: number) => Uint8Array;
  newId?: () => string;
}

export interface RegisterInput {
  email: string;
  name: string;
  password: string;
  /** The new account's Secret Key, as text. */
  secretKey: string;
  /** The setup grant: present for the first admin, absent for an open sign-up. */
  setupGrant?: string;
  /** The token of an invitation link: an invited address registers with sign-ups closed. */
  inviteToken?: string;
}

export interface Registered {
  userId: string;
  admin: boolean;
  /** Handles for the sign-in that follows; the caller overwrites them when done. */
  masterKey: Uint8Array;
  twoSkd: { opaqueKey: Uint8Array; secretKey: Uint8Array };
  wrappedRootKey: Uint8Array;
  /** The account's private keys under the user key, for the sign-in to open them. */
  sealedPrivateKeys: Uint8Array;
  /** The server holds the account until the link mailed to its address is opened. */
  emailConfirmationRequired: boolean;
}

/** The active `opaque2` key to register under, where the server offers it. */
async function activeKey(deps: RegisterDeps, email: string): Promise<Opaque2ServerKey | undefined> {
  if (!(await serverTakes(deps.features, 'opaque2'))) return undefined;
  const { prelogin } = deps.api;
  const { verifyOpaque2ServerKey } = deps.crypto;
  if (!prelogin || !verifyOpaque2ServerKey) return undefined;
  const dto = await prelogin(email);
  if (!dto.stronger) return undefined;
  return (await checkServerKeys({ verifyOpaque2ServerKey }, dto.stronger)).keys[0];
}

export async function registerAccount(deps: RegisterDeps, input: RegisterInput): Promise<Registered> {
  const server = await activeKey(deps, input.email);
  if (server) {
    try {
      return await register(deps, input, server);
    } catch (error) {
      // Switched off since the config was read: the account is made as before.
      if (!isApiError(error, 'opaque2-not-offered')) throw error;
    }
  }
  return register(deps, input);
}

/** One registration, on `opaque2` under `server`'s key, else on `opaque1`. */
async function register(
  deps: RegisterDeps,
  input: RegisterInput,
  server?: Opaque2ServerKey,
): Promise<Registered> {
  const randomBytes =
    deps.randomBytes ?? ((n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
  const userId = (deps.newId ?? (() => globalThis.crypto.randomUUID()))();
  const salt = randomBytes(16);
  const masterKey = await deps.crypto.masterKey(input.password.normalize('NFC'), {
    ...NEW_ACCOUNT_KDF,
    salt,
  });
  let opaqueState: OpaqueState | undefined;
  let exportKey: Uint8Array | undefined;
  let skHandle: Uint8Array | undefined;
  let opaqueKey: Uint8Array | undefined;
  const releaseHandle = (handle: Uint8Array | OpaqueState | undefined) => {
    if (handle === undefined) return;
    const copy = handle instanceof Uint8Array ? handle.slice() : handle;
    void deps.crypto.release?.(copy).catch(() => undefined);
  };
  const store = deps.secretKeys ?? secretKeys;
  try {
    skHandle = await deps.crypto.secretKeyV2Import(input.secretKey);
    opaqueKey = await deps.crypto.derive2skdAuthSecretV3(masterKey, skHandle, salt);
    const { registerStart2, registerFinish2 } = deps.api;
    const { opaque2RegisterStart, opaque2RegisterFinish } = deps.crypto;
    if (server && !(registerStart2 && registerFinish2 && opaque2RegisterStart && opaque2RegisterFinish)) {
      throw new Error('opaque2 registration is unavailable');
    }
    const first = server
      ? await opaque2RegisterStart!(opaqueKey, input.email, server)
      : await deps.crypto.opaqueRegisterStart(opaqueKey);
    opaqueState = first.state;
    const start = {
      email: input.email,
      request: encodeB64(first.request),
      setupGrant: input.setupGrant ?? null,
      ...(input.inviteToken ? { inviteToken: input.inviteToken } : {}),
    };
    const started = server
      ? await registerStart2!({ ...start, epoch: server.epoch })
      : await deps.api.registerStart(start);
    const opaqueEpoch = server ? server.epoch : (started as { opaqueEpoch?: number }).opaqueEpoch;
    const finishRegistration = server ? opaque2RegisterFinish! : deps.crypto.opaqueRegisterFinish;
    const second = await finishRegistration(first.state, opaqueKey, decodeB64(started.response));
    opaqueState = undefined;
    exportKey = second.exportKey;
    const keys = await deps.crypto.newAccountSk2(userId, masterKey, skHandle, exportKey);
    // `newAccountSk2` consumed exportKey in the worker on success; wipe and clear it so finally does not release it again.
    wipe(exportKey);
    exportKey = undefined;
    const sealed =
      keys.sealedSecretKey && (await serverTakes(deps.features, SECRET_KEY_FEATURE))
        ? { sealedSecretKey: encodeB64(keys.sealedSecretKey) }
        : {};
    const before = (await store.find(input.email)).pending;
    // Kept before it is sent: a lost answer must not lose the key of an account that was made.
    await store.pend(input.email, input.secretKey);
    const putNoteBack = (deps.unsure ?? unsureNotes).raise(input.email, 'account');
    const finish = server ? registerFinish2! : deps.api.registerFinish;
    const done = await finish({
      userId,
      email: input.email,
      name: input.name,
      upload: encodeB64(second.upload),
      kdf: { ...NEW_ACCOUNT_KDF, salt: encodeB64(salt) },
      publicBundle: encodeB64(keys.publicBundle),
      bundleSignature: encodeB64(keys.bundleSignature),
      sealedPrivateKeys: encodeB64(keys.sealedPrivateKeys),
      wrappedRootKey: encodeB64(keys.wrappedRootKey),
      setupGrant: input.setupGrant ?? null,
      secretKeyVersion: 2,
      ...sealed,
      ...(input.inviteToken ? { inviteToken: input.inviteToken } : {}),
      // A server that doesn't name its key doesn't take the field either.
      ...(opaqueEpoch === undefined ? {} : { opaqueEpoch }),
    }).catch(async (error: unknown) => {
      if (isApiError(error, 'already-exists')) {
        // The account there may be this request's own first copy: the key stays, and the person may
        // still say that an account they had already has none.
        await store.pend(input.email, input.secretKey, { passwordOnly: true });
      } else if (!keysMayHaveChanged(error)) {
        // Refused, so no account was made with it: unless an earlier try sent this very key.
        putNoteBack();
        if (before !== input.secretKey) await store.dropPending(input.email, input.secretKey);
      }
      throw error;
    });
    (deps.unsure ?? unsureNotes).clear(input.email);
    await store.confirm(input.email, input.secretKey);
    return {
      userId: done.userId,
      admin: done.admin,
      masterKey,
      twoSkd: { opaqueKey, secretKey: skHandle },
      wrappedRootKey: keys.wrappedRootKey,
      sealedPrivateKeys: keys.sealedPrivateKeys,
      emailConfirmationRequired: done.emailConfirmationRequired === true,
    };
  } catch (error) {
    releaseHandle(masterKey);
    releaseHandle(opaqueKey);
    releaseHandle(skHandle);
    wipe(masterKey, opaqueKey, skHandle);
    throw error;
  } finally {
    releaseHandle(opaqueState);
    releaseHandle(exportKey);
    wipe(exportKey);
  }
}
