import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { createBundlesApi } from '@/api/bundles';
import { ApiError, isApiError, isDeviceProofRefusal } from '@/api/errors';
import { createPasskeysApi } from '@/api/passkeys';
import { createProfileApi } from '@/api/profile';
import { type RotationPlanDto, createRotationApi } from '@/api/rotation';
import { createSendsApi } from '@/api/sends';
import { keepReloadCopy } from '@/app/persistence';
import { api, reloadShare, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { type CryptoPort, vaultCrypto } from '@/crypto-port';
import '@/i18n/account';
import '@/local/stores';
import { PRF_WRAP_FEATURE, SECRET_KEY_FEATURE, newSecretKey } from '@/features/secretKey/account';
import { serverFeatures } from '@/features/secretKey/browser';
import { secretKeys } from '@/features/secretKey/store';
import { checkSpaceChain } from '@/features/spaces/chain';
import { spaceDeps } from '@/features/spaces/deps';
import { SpaceUnreachableError } from '@/features/spaces/keys';
import { CredentialsError } from '@/lib/errors';
import { assertWithPasskeyAndPrf } from '@/lib/passkey';
import { decodeB64 } from '@/lib/b64url';
import { isOneOf } from '@/lib/kitPiece';
import { withKeys } from '@/local/gate';
import { manifestKeeper } from '@/manifest/instance';
import { parseBundle, uuidBytes } from '@/sharing/bundle';
import { passkeyNotes } from '@/features/auth/passkeyNotes';
import { oldCopyNotes } from '@/lib/wrapMarks';
import { gatedPrf } from './keyGate';
import { describeProfileError } from './profileErrors';
import { useWireProof } from './useWireProof';
import type { RotateContact, RotateDone, RotateImpact, RotateKeysProps } from './RotateKeysCard';
import {
  type RotationDeps,
  type RotationProgress,
  readdPasskeyUnlock,
  recoveryKeyIn,
  ROTATION_FEATURE,
  RotationBlockedError,
  RotationCancelled,
  RotationConflictsError,
  RotationItemsError,
  RotationSupersededError,
  type InstallAnswer,
  RotationPasswordError,
  RotationPendingError,
  RotationProofSpentError,
  RotationUnknownError,
  rotateKeys,
  rotationSession,
} from './rotationModel';
import { type SpaceMoverDeps, type SpacesOutcome, SpaceNotReadyError, resumeSpaces } from './rotationSpaces';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import type { Described } from './errors';

const rotationApi = createRotationApi(api);
const sendsApi = createSendsApi(api);
const passkeysApi = createPasskeysApi(api);
const profileApi = createProfileApi(api);
const spaceMover: SpaceMoverDeps = {
  spaces: spaceDeps,
  crypto: vaultCrypto,
  bundles: createBundlesApi(api),
  lists: {
    keep: (space) => manifestKeeper.acceptedList(`space:${space}`),
    sign: (space) => manifestKeeper.signAfterReplacement(`space:${space}`),
  },
};
const planKey = ['security', 'rotation-plan'] as const;

/** The passkeys' names, for the lists; empty when they can't be had. */
async function passkeyNames(): Promise<Map<string, string>> {
  const names = new Map<string, string>();
  try {
    for (const passkey of await passkeysApi.list()) names.set(passkey.id, passkey.name);
  } catch {
    // Without the names the lists say "Passkey".
  }
  return names;
}

/** The Secret Key the server's copy opens to, when there is one and it opens. */
async function keptKey(): Promise<string | undefined> {
  try {
    const { sealedSecretKey } = await api.accountKeys();
    if (sealedSecretKey) return (await vaultCrypto.openSecretKey(decodeB64(sealedSecretKey))).formatted;
  } catch {
    // Then there is none to go by.
  }
  return undefined;
}

/**
 * The account's Secret Key: the one this browser holds, else the server's copy, which may be an
 * older one and so never takes the held key's place.
 */
async function accountKey(email: string): Promise<string | undefined> {
  return (await secretKeys.find(email)).current ?? (await keptKey());
}

/**
 * Remembers, for a replacement finished after a closed page, that somebody may have a copy and the
 * spaces' keys are to be replaced.
 */
const renewalMark = {
  key: (userId: string | null) => `kemlock.renewSpaceKeys.${userId ?? ''}`,
  due(userId: string | null): boolean {
    try {
      return localStorage.getItem(this.key(userId)) !== null;
    } catch {
      return false;
    }
  },
  set(userId: string | null, due: boolean): void {
    try {
      if (due) localStorage.setItem(this.key(userId), '1');
      else localStorage.removeItem(this.key(userId));
    } catch {
      // Then the finishing form's tick is not set for the person.
    }
  },
};

const SPACE_ERRORS = { check: 'spaceCheck', keys: 'spaceKeys', move: 'spaceMove' } as const;

/** What the person is told of a failure of the rotation: its own cases first. */
function describeRotation(error: unknown): Described {
  // Whatever answered says nothing of the install: it must not read as "nothing changed".
  if (error instanceof RotationUnknownError) return { id: 'security.rotate.error.unknown' };
  if (error instanceof RotationPasswordError) {
    return { id: error.tried === 'held' ? 'security.rotate.error.heldKey' : 'profile.error.wrong' };
  }
  if (error instanceof RotationPendingError) return { id: 'security.rotate.error.pending' };
  if (error instanceof RotationItemsError) {
    return {
      id: `security.rotate.items.${error.trouble}` as const,
      values: { count: error.items.length, names: error.items.map((item) => item.name).join(', ') },
    };
  }
  if (error instanceof RotationSupersededError) return { id: 'security.rotate.error.superseded' };
  if (error instanceof RotationConflictsError) {
    return { id: 'security.rotate.error.conflictsCount', values: { n: error.count } };
  }
  if (isApiError(error, 'proof-refused')) return { id: 'security.rotate.error.proofRefused' };
  // The password was tried before anything started, so this is not a mistyped one.
  if (error instanceof ApiError && error.status === 401 && !isDeviceProofRefusal(error)) {
    return { id: 'security.rotate.error.notAccepted' };
  }
  if (error instanceof RotationBlockedError) {
    if (error.reason === 'spaces') return { id: 'security.rotate.blocked.spaces' };
    if (error.reason === 'federated') return { id: 'security.rotate.blocked.federated' };
    if (error.reason === 'newKey') return { id: 'security.rotate.error.needsNewKey' };
    return { id: 'security.rotate.error.items' };
  }
  if (error instanceof RotationProofSpentError) return { id: 'security.rotate.error.proof' };
  if (isApiError(error, 'rotation-incomplete')) return { id: 'security.rotate.error.incomplete' };
  if (isApiError(error, 'rotation-federated')) return { id: 'security.rotate.blocked.federated' };
  if (isApiError(error, 'spaces-need-rekey')) return { id: 'security.rotate.blocked.spaces' };
  if (error instanceof SpaceNotReadyError) {
    return {
      id: `security.rotate.error.${SPACE_ERRORS[error.reason]}` as const,
      values: { named: error.spaceName === null ? 'no' : 'yes', name: error.spaceName ?? '' },
    };
  }
  if (error instanceof SpaceUnreachableError) return { id: 'security.rotate.error.spaceUnreachable' };
  if (isApiError(error, 'rotation-spaces-pending')) return { id: 'security.rotate.error.pending' };
  if (isApiError(error, 'rotation-conflicts')) return { id: 'security.rotate.error.conflicts' };
  // The password proven again to end the spaces' part.
  if (error instanceof CredentialsError) {
    return { id: error.tried === 'held' ? 'security.rotate.error.heldKey' : 'profile.error.wrong' };
  }
  // With no password, the new keys would leave nothing that opens the vault.
  if (isApiError(error, 'last-way-in')) return { id: 'security.rotate.error.lastWayIn' };
  return describeProfileError(error);
}

/**
 * A rotation plan's emergency contacts, each with its fingerprint, worked out here, when its bundle
 * carries a valid self-signature (`granteeBundleSignature`), names the grant's grantee, and does
 * not belong to this account. One that does not is listed without a bundle: the rotation removes it,
 * and the person has to be told which.
 */
export async function verifiedRotationContacts(
  emergency: RotationPlanDto['emergency'],
  ownUserId: string | null,
  crypto: Pick<CryptoPort, 'verifyBundle' | 'fingerprint'>,
): Promise<RotateContact[]> {
  return Promise.all(
    emergency.map(async (grant): Promise<RotateContact> => {
      const listed = { id: grant.id, email: grant.granteeEmail ?? '' };
      const unverified: RotateContact = { ...listed, bundle: null, fingerprint: null };
      if (!grant.granteeId || !grant.granteeBundle || !grant.granteeBundleSignature) return unverified;
      if (ownUserId !== null && grant.granteeId === ownUserId) return unverified;
      let bundleBytes: Uint8Array;
      let sigBytes: Uint8Array;
      let granteeBytes: Uint8Array;
      try {
        bundleBytes = decodeB64(grant.granteeBundle);
        sigBytes = decodeB64(grant.granteeBundleSignature);
        granteeBytes = uuidBytes(grant.granteeId);
      } catch {
        return unverified;
      }
      const parsed = parseBundle(bundleBytes);
      if (!parsed || !parsed.accountId.every((byte, i) => byte === granteeBytes[i])) return unverified;
      if (!(await crypto.verifyBundle(bundleBytes, sigBytes))) return unverified;
      return { ...listed, bundle: grant.granteeBundle, fingerprint: await crypto.fingerprint(bundleBytes) };
    }),
  );
}

/** "Rotate account keys" on Account security: the plan the server gives, and the rotation itself. */
export function useRotateKeys(email: string, twoStep: boolean, usesSecretKey = false) {
  const queryClient = useQueryClient();
  const state = useSessionState(session);
  const plan = useQuery({
    queryKey: planKey,
    queryFn: () => rotationApi.plan(),
    retry: false,
    enabled: email !== '',
  });
  // Each emergency contact's fingerprint, worked out here only after verifying the bundle's self-signature.
  const contacts = useQuery({
    queryKey: ['security', 'rotation-contacts', plan.dataUpdatedAt, state.userId],
    enabled: plan.data !== undefined,
    queryFn: () => verifiedRotationContacts(plan.data?.emergency ?? [], state.userId, vaultCrypto),
  });
  const features = useQuery({
    queryKey: ['security', 'server-features'],
    queryFn: () => serverFeatures().catch((): readonly string[] => []),
    enabled: email !== '',
  });
  const takes = (name: string) => features.data?.includes(name) === true;
  const heldKey = useQuery({
    queryKey: ['security', 'held-secret-key', email],
    queryFn: async () => (await secretKeys.find(email)).current !== undefined,
    enabled: email !== '',
  });
  // A Secret Key added to an account that had none: its vault key is offered for replacement too.
  // The profile says it for an account with a password, the server's copy for one without.
  const profile = useQuery({
    queryKey: ['profile'],
    queryFn: () => profileApi.get(),
    staleTime: 60_000,
    enabled: email !== '',
  });
  const keptCopy = useQuery({
    queryKey: ['secret-key-state', 'rotate', email],
    queryFn: async () => (await api.accountKeys()).sealedSecretKey !== undefined,
    enabled: email !== '' && plan.data?.hasPassword === false,
  });
  const hasKey =
    plan.data === undefined
      ? undefined
      : plan.data.hasPassword
        ? profile.data && (profile.data.secretKeyVersion ?? 0) >= 1
        : keptCopy.data;
  const [lacked, setLacked] = useState(false);
  if (hasKey === false && !lacked) setLacked(true);
  /** This page replaced the key with a new Secret Key already. */
  const [replacedWithKey, setReplacedWithKey] = useState(false);

  const { run, pending, error } = useRun(describeRotation);
  /** The held Secret Key was refused: it may have been replaced elsewhere, so another is asked for. */
  const [heldRefused, setHeldRefused] = useState(false);
  /** The items the last try stopped at, when the person may leave them behind. */
  const [leftBehind, setLeftBehind] = useState<string[] | null>(null);
  const noteRefused = (caught: unknown): never => {
    if (
      (caught instanceof RotationPasswordError || caught instanceof CredentialsError) &&
      caught.tried === 'held'
    ) {
      setHeldRefused(true);
    }
    if (caught instanceof RotationItemsError && caught.trouble === 'older') {
      setLeftBehind(caught.items.map((item) => item.id));
    }
    throw caught;
  };
  const keyProof = useKeyProof(run);
  const wire = useWireProof();
  const [progress, setProgress] = useState<RotationProgress | null>(null);
  const [done, setDone] = useState<RotateDone | null>(null);
  /**
   * The step right before the install, with the new kit where one is made, and what takes the
   * person's answer back to it.
   */
  const [confirming, setConfirming] = useState<{
    pieces: string[];
    askProof: boolean;
    refused?: Described;
    conflicts?: number;
    answer: (given: InstallAnswer) => void;
  } | null>(null);
  /** The passkeys offered for their copies of the new key, while the rotation waits for them. */
  const [touching, setTouching] = useState<{
    passkeys: Array<{ id: string; name: string; used: boolean }>;
    keyDiffers: boolean;
    touch: (id: string) => Promise<void>;
    answer: (go: boolean) => void;
  } | null>(null);
  const touchRun = useRun(describeRotation);
  /** Read once after a rotation: asking for a passkey must not wait on the network first. */
  const readdKey = useRef<string | undefined>(undefined);
  /** A kit was shown and the rotation ended without installing it. */
  const [kitUnused, setKitUnused] = useState(false);
  /** A new Secret Key's sheet was saved and the replacement ended without installing it. */
  const [keyUnused, setKeyUnused] = useState(false);
  /**
   * Another device replaced the key meanwhile, after a kit or a sheet was made here: what was made
   * opens nothing, and nothing can be said of what the person had before.
   */
  const [overtaken, setOvertaken] = useState(false);
  /** What the last try at finishing the spaces left. */
  const [unfinished, setUnfinished] = useState<SpacesOutcome | null>(null);
  /** The spaces as they were when finishing deleted the previous keys. */
  const [finishedSpaces, setFinishedSpaces] = useState<SpacesOutcome['moves'] | null>(null);
  // Its own run: a key's touch on the kit screen must not end the rotation's own `busy`.
  const kitRun = useRun(describeRotation);
  const kitKeyProof = useKeyProof(kitRun.run);
  // Leaving the page answers the kit screen "no", so the rotation ends instead of waiting for ever.
  const left = useRef(false);
  const waiting = useRef<((given: false) => void) | null>(null);
  useEffect(() => {
    left.current = false;
    return () => {
      left.current = true;
      waiting.current?.(false);
    };
  }, []);
  const askProof = () =>
    api
      .send({ method: 'POST', path: '/kem/v1/account/two-factor/proof' })
      .then(() => true)
      .catch(() => false);
  /** The passkeys whose unlock the last rotation removed, with the credential to touch for each. */
  const [removed, setRemoved] = useState<Array<{ id: string; credentialId: string }>>([]);

  const planError = plan.error instanceof ApiError ? plan.error : undefined;
  const blocked: RotateKeysProps['blocked'] =
    planError?.slug === 'rotation-federated'
      ? 'federated'
      : (plan.data?.spaces ?? 0) > 0 && !takes(ROTATION_FEATURE)
        ? 'spaces'
        : null;
  const impact: RotateImpact | undefined = plan.data && features.data
    ? {
        spaces: plan.data.spaces,
        conflicts: plan.data.conflicts ?? 0,
        ...(plan.data.conflictsSeen !== undefined ? { conflictsSeen: plan.data.conflictsSeen } : {}),
        replicas: (plan.data.replicas ?? []).map((replica) => replica.address),
        notKept: plan.data.notKept ?? [],
        offersNewKey: takes(SECRET_KEY_FEATURE),
        takesPrfWrap: takes(PRF_WRAP_FEATURE),
        oldPasskeyCopy:
          oldCopyNotes.has(state.userId ?? '') || plan.data.passkeys.some((passkey) => passkey.wrapVersion === 1),
        holdsKey: heldKey.data === true,
        contacts: contacts.data ?? [],
        passkeys: plan.data.passkeys.length,
        emergency: plan.data.emergency.length,
        asContact: plan.data.asContact.length,
        recovery: plan.data.recovery.length,
        hasKit: plan.data.kit !== null,
        hasPassword: plan.data.hasPassword,
      }
    : undefined;

  const props: RotateKeysProps = {
    impact,
    blocked,
    twoStep,
    usesSecretKey: usesSecretKey || heldRefused,
    leftBehind,
    keyProof,
    busy: pending,
    progress,
    done,
    confirming: confirming
      ? {
          pieces: confirming.pieces,
          askProof: confirming.askProof,
          ...(confirming.conflicts !== undefined ? { conflicts: confirming.conflicts } : {}),
          ...(confirming.refused ? { refused: confirming.refused } : {}),
          ...(kitKeyProof ? { keyProof: kitKeyProof } : {}),
          ...(kitRun.error ? { keyError: kitRun.error } : {}),
          busy: kitRun.pending,
        }
      : null,
    passkeyStep: touching
      ? {
          passkeys: touching.passkeys,
          keyDiffers: touching.keyDiffers,
          busy: touchRun.pending,
          ...(touchRun.error ? { error: touchRun.error } : {}),
        }
      : null,
    kitUnused,
    keyUnused,
    overtaken,
    email,
    // The previous keys are still kept: the spaces' part is finished before anything else.
    toFinish: plan.data?.previousKeys && takes(ROTATION_FEATURE) ? (unfinished?.moves ?? []) : null,
    unlisted: unfinished?.unlisted === true,
    finishedSpaces,
    renewDue: renewalMark.due(state.userId) || oldCopyNotes.has(state.userId ?? ''),
    keyAdded: lacked && hasKey === true && !replacedWithKey,
    actions: {
      newSecretKey: async () => (await run(() => newSecretKey(vaultCrypto))) ?? null,
      finishSpaces: async ({ password, secretKey, proof, leaveBehind, mayBeCopied }) => {
        renewalMark.set(state.userId, mayBeCopied === true);
        const outcome = await run(async () =>
          resumeSpaces(
            {
              api: {
                ...rotationApi,
                prelogin: api.prelogin,
                accountProtocol: api.accountProtocol,
                loginStart2: api.loginStart2,
                opaqueStart: api.opaqueStart,
              },
              mover: spaceMover,
              crypto: vaultCrypto,
            },
            {
              email,
              ...(password !== undefined ? { password } : {}),
              ...(secretKey !== undefined ? { secretKey } : {}),
              ...(proof !== undefined ? { proof } : {}),
              ...(leaveBehind ? { leaveBehind } : {}),
              ...(mayBeCopied ? { mayBeCopied } : {}),
            },
          ).catch(noteRefused),
        );
        // Spaces may have been opened here: what was closed is read again, and their lists judged
        // again, or the vault goes on calling them unchecked until something else changes.
        void queryClient.invalidateQueries({ queryKey: ['vault'], refetchType: 'all' });
        void manifestKeeper.verify(true);
        if (!outcome) return false;
        if (outcome.finished) renewalMark.set(state.userId, false);
        setUnfinished(outcome);
        const forOthers = outcome.moves.some((move) => move.status !== 'moved' || move.askOwner);
        setFinishedSpaces(outcome.finished && forOthers ? outcome.moves : null);
        await queryClient.invalidateQueries({ queryKey: planKey });
        return outcome.finished;
      },
      confirmKit: (typed, proof, dropConflicts) => {
        if (!confirming || (confirming.pieces.length > 0 && !isOneOf(typed, confirming.pieces))) return false;
        confirming.answer({
          ...(proof === undefined ? {} : { proof }),
          ...(dropConflicts === undefined ? {} : { dropConflicts }),
        });
        return true;
      },
      cancelKit: () => confirming?.answer(false),
      touchPasskey: async (id) => {
        await touching?.touch(id);
      },
      passkeysDone: (go) => touching?.answer(go),
      askProof,
      dismiss: () => {
        readdKey.current = undefined;
        setDone(null);
        setKeyUnused(false);
        setOvertaken(false);
      },
      readdPasskey: async (id, proof) => {
        const target = removed.find((passkey) => passkey.id === id);
        if (!target) return false;
        const kept = await run(async () => {
          const held = readdKey.current ?? (await accountKey(email));
          if (held === undefined) throw new Error("the account's Secret Key can't be had here");
          const account = state.userId ?? undefined;
          // The proof is built only after the passkey touch succeeds, since a login state works once.
          await readdPasskeyUnlock(
            {
              api: { putPrf: (...args) => withKeys(account, () => passkeysApi.putPrf(...args)) },
              crypto: gatedPrf(account, vaultCrypto),
              secretKey: held,
              assert: assertWithPasskeyAndPrf,
            },
            target,
            proof === undefined ? undefined : () => wire(proof),
          );
          return true;
        });
        if (kept) await queryClient.invalidateQueries({ queryKey: ['security', 'passkeys'] });
        return kept === true;
      },
      start: async ({
        password,
        secretKey,
        newSecretKey: newKey,
        dropConflicts,
        dropConflictsSeen,
        goOnWithout,
        makeKit,
        emergencyKeep,
        mayBeCopied: said,
      }) => {
        const { userId, deviceId } = state;
        if (!userId || !deviceId) return false;
        // However it was started, a copy an old passkey copy gave away is still out.
        const mayBeCopied = said === true || oldCopyNotes.has(userId);
        // The new Recovery Kit's pieces exist only here: kept from the moment the server has the keys,
        // so a failure after that, in this browser, does not lose them.
        const installed: { kit: { kitId: string; pieces: string[] } | null; seen: boolean; fingerprint: string } = {
          kit: null,
          seen: false,
          fingerprint: '',
        };
        // The kit the person was shown and may have saved, installed or not.
        const shown: { kit: { kitId: string; pieces: string[] } | null; unknown: boolean; overtaken?: boolean } = {
          kit: null,
          unknown: false,
        };
        setKitUnused(false);
        setKeyUnused(false);
        setOvertaken(false);
        setUnfinished(null);
        const needsKey = plan.data?.hasPassword === false;
        /** Shows the step before the install and waits for the person. */
        const onScreen = (pieces: string[], proofNeeded: boolean, refused: unknown, conflicts: number | undefined) =>
          new Promise<InstallAnswer>((resolve) => {
            if (left.current) {
              resolve(false);
              return;
            }
            const answer = (given: InstallAnswer) => {
              waiting.current = null;
              setConfirming(null);
              resolve(given);
            };
            waiting.current = answer;
            // The code is mailed once the screen that asks for it is up.
            if (proofNeeded && twoStep && !needsKey) void askProof();
            kitRun.clearError();
            setConfirming({
              pieces,
              askProof: proofNeeded,
              ...(refused !== undefined ? { refused: describeRotation(refused) } : {}),
              ...(conflicts !== undefined ? { conflicts } : {}),
              answer,
            });
          });
        const deps: RotationDeps = {
          api: {
            ...rotationApi,
            prelogin: api.prelogin,
            accountProtocol: api.accountProtocol,
            loginStart2: api.loginStart2,
            opaqueStart: api.opaqueStart,
            sync: api.sync,
            credentialsStart: profileApi.credentialsStart,
          },
          features: serverFeatures,
          spaces: spaceMover,
          recoveryKeys: async (space, keySeq) => {
            const trust = await checkSpaceChain(spaceDeps, space, userId);
            return trust.kind === 'verified' ? recoveryKeyIn(trust.view, keySeq) : undefined;
          },
          keptKey,
          passkeys: {
            assert: assertWithPasskeyAndPrf,
            confirm: async (offered, touch, keyDiffers) => {
              const names = await passkeyNames();
              return new Promise<boolean>((resolve) => {
                if (left.current) {
                  resolve(false);
                  return;
                }
                const answer = (go: boolean) => {
                  waiting.current = null;
                  setTouching(null);
                  resolve(go);
                };
                waiting.current = answer;
                touchRun.clearError();
                setTouching({
                  keyDiffers,
                  passkeys: offered.map(({ id }) => ({ id, name: names.get(id) ?? 'Passkey', used: false })),
                  answer,
                  touch: async (id) => {
                    const target = offered.find((passkey) => passkey.id === id);
                    if (!target) return;
                    const made = await touchRun.run(async () => {
                      await touch(target);
                      return true;
                    });
                    if (!made) return;
                    setTouching(
                      (current) =>
                        current && {
                          ...current,
                          passkeys: current.passkeys.map((passkey) =>
                            passkey.id === id ? { ...passkey, used: true } : passkey,
                          ),
                        },
                    );
                  },
                });
              });
            },
          },
          sends: sendsApi,
          crypto: vaultCrypto,
          userId,
          deviceId,
          manifest: (items) => manifestKeeper.rotationManifest(items),
          // The vault is asked for only when a replacement runs.
          checkItems: async (served) => (await import('@/features/vault/hooks')).checkItems(`user:${userId}`, served),
          confirmKit: ({ kitId, pieces, refused, conflicts }) => {
            shown.kit = { kitId, pieces };
            return onScreen(pieces, twoStep || needsKey, refused, conflicts);
          },
          confirmInstall: ({ proof, refused, conflicts }) =>
            onScreen(
              [],
              proof || needsKey || isApiError(refused, 'proof-required') || isApiError(refused, 'proof-refused'),
              refused,
              conflicts,
            ),
          // Written before the install is sent: a lost answer or a closed tab must not forget that
          // somebody may have a copy of what the spaces still hold.
          sending: (spaces) => {
            const due = renewalMark.due(userId);
            if (mayBeCopied && spaces > 0) renewalMark.set(userId, true);
            return () => renewalMark.set(userId, due);
          },
          onInstalled: ({ kit, fingerprint }) => {
            renewalMark.set(userId, mayBeCopied === true && (plan.data?.spaces ?? 0) > 0);
            // The keys are replaced; what the spaces still need is in the mark above.
            oldCopyNotes.clear(userId);
            // The offer above the vault screens goes with it.
            passkeyNotes.setOldCopy(undefined);
            passkeyNotes.setOldCopy(undefined);
            installed.kit = kit;
            installed.seen = true;
            installed.fingerprint = fingerprint;
          },
          // The new security stamp ends this device's tokens with the install: it carries on with
          // the ones it is given, and nothing ends the session while the two are changed over.
          session: rotationSession(api, session),
        };
        setProgress({ phase: 'plan', done: 0, total: 1 });
        const result = await run(() =>
          rotateKeys(
            deps,
            {
              email,
              password,
              ...(secretKey !== undefined ? { secretKey } : {}),
              ...(newKey !== undefined ? { newSecretKey: newKey } : {}),
              ...(dropConflicts !== undefined ? { dropConflicts } : {}),
              ...(dropConflictsSeen !== undefined ? { dropConflictsSeen } : {}),
              ...(goOnWithout !== undefined ? { goOnWithout } : {}),
              finishWithPassword: !twoStep,
              askProof: twoStep,
              ...(mayBeCopied ? { mayBeCopied } : {}),
              makeKit,
              emergencyKeep,
            },
            setProgress,
          ).catch((caught: unknown) => {
            // Cancelled at the kit: nothing was installed, and there is nothing to report.
            if (caught instanceof RotationCancelled) return undefined;
            if (caught instanceof RotationUnknownError) shown.unknown = true;
            if (caught instanceof RotationSupersededError) shown.overtaken = true;
            return noteRefused(caught);
          }),
        );
        setProgress(null);
        if (!result) {
          if (installed.seen) {
            // The server has the new keys and this browser could not finish: the other devices are
            // signed out and this one signs in again. Show the kit, which nothing else holds.
            setDone({
              fingerprint: installed.fingerprint,
              failed: true,
              kit: installed.kit,
              removed: { passkeys: [], emergency: 0, recovery: 0 },
              passkeys: [],
              newKey: newKey !== undefined,
              ...(newKey !== undefined ? { secretKey: newKey } : {}),
            });
            return 'ended';
          } else if (shown.unknown) {
            // The server may have the new keys: the pieces stay on screen beside saying so.
            setDone({
              fingerprint: '',
              failed: true,
              unknown: true,
              kit: shown.kit,
              newKey: newKey !== undefined,
              ...(newKey !== undefined ? { secretKey: newKey } : {}),
              removed: { passkeys: [], emergency: 0, recovery: 0 },
              passkeys: [],
            });
            return 'ended';
          } else if (shown.overtaken) {
            if (shown.kit || newKey !== undefined) setOvertaken(true);
          } else {
            if (shown.kit) setKitUnused(true);
            if (newKey !== undefined) setKeyUnused(true);
          }
          return false;
        }
        // This tab's reload copy is for the old key version: make it again, or the next reload asks.
        try {
          await keepReloadCopy({ session, crypto: vaultCrypto, share: reloadShare }, result.keyVersion);
        } catch {
          session.sealedRoot.clear();
        }
        // The install stored a list the new key signed. Should it not have (none could be made),
        // the next is signed now, listing the re-encrypted items.
        try {
          await manifestKeeper.wrote(result.rewritten);
          await manifestKeeper.flush();
        } catch {
          // The keeper shows a failed publish itself, and tries again after the next write.
        }
        if (newKey !== undefined) setReplacedWithKey(true);
        if (result.spaces?.finished) renewalMark.set(userId, false);
        setRemoved(result.removed.passkeys);
        setUnfinished(result.spaces);
        // A passkey opens the vault again only with the Secret Key beside it.
        readdKey.current = await accountKey(email).catch(() => undefined);
        const canReadd =
          (await serverFeatures().catch((): readonly string[] => [])).includes(PRF_WRAP_FEATURE) &&
          readdKey.current !== undefined;
        const names = await passkeyNames();
        setDone({
          fingerprint: result.fingerprint,
          kit: result.kit,
          removed: result.removed,
          newKey: newKey !== undefined,
          oldCopies: result.pendingReplicas.map(({ address, keepsOldCopies }) => ({ address, keepsOldCopies })),
          spaces: result.spaces,
          keyDiffers: result.keyDiffers === true,
          canReadd,
          passkeys: result.removed.passkeys.map((passkey) => ({
            id: passkey.id,
            name: names.get(passkey.id) ?? 'Passkey',
          })),
        });
        await queryClient.invalidateQueries();
        if (result.spaces) void manifestKeeper.verify(true);
        return true;
      },
    },
  };
  return { props, error };
}
