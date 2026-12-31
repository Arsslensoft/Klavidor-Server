import { Link, getRouteApi, useNavigate, useRouter } from '@tanstack/react-router';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createNewDeviceApi } from '@/api/devices';
import { isApiError, isDeviceProofRefusal } from '@/api/errors';
import { createSecurityKeyStepApi, type SecurityKeyStepApi } from '@/api/passkeys';
import type { TokenResponse } from '@/api/types';
import { discardSignIn } from '@/app/actions';
import { api, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { vaultCrypto } from '@/crypto-port';
import { type MessageId, useT } from '@/i18n';
import { type Described, describeError } from '@/lib/errors';
import { thisDevice } from '@/lib/device';
import { assertWithPasskey, SecurityKeyRejectedError } from '@/lib/passkey';
import { AuthPage } from '@/ui/AuthPage';
import { Button } from '@/ui/Button';
import { CompareGroups } from '@/ui/CompareGroups';
import { Notice } from '@/ui/Notice';
import { Way } from './Unlock';
import { afterSignIn } from './afterSignIn';
import { describeSignInError, secondStepIsOver } from './describeSignIn';
import { SecondStep } from './SecondStep';
import { answerStep, type StepApi, type StepCode } from './signIn';
import {
  ApprovalRefused,
  type ApprovalOutcome,
  type ApprovalProgress,
  type DeviceApprovalDeps,
  signInWithAnotherDevice,
  answerSecondStep,
} from './approvalFlow';

const route = getRouteApi('/sign-in/device');

type Ended = Exclude<ApprovalOutcome, { status: 'signed-in' }>;

/** The comparison, against the fingerprint the approving device shows (ui/CompareGroups). */
function FingerprintCompare({
  fingerprint,
  onCompare,
}: {
  fingerprint: string;
  onCompare?: ((matches: boolean) => void) | undefined;
}) {
  const t = useT();
  const [matched, setMatched] = useState('');
  return (
    <>
      <CompareGroups
        fingerprint={fingerprint}
        onMatch={setMatched}
        heading={t('deviceApproval.fingerprint')}
        hint={t('deviceApproval.fingerprint.hint')}
        prompt={t('deviceApproval.fingerprint.typeGroups')}
        wrong={t('deviceApproval.fingerprint.groupsWrong')}
      />
      <Button
        variant="primary"
        size="large"
        block
        isDisabled={matched !== fingerprint}
        onPress={() => onCompare?.(true)}
      >
        {t('deviceApproval.fingerprint.match')}
      </Button>
      <Button block onPress={() => onCompare?.(false)}>
        {t('deviceApproval.fingerprint.differ')}
      </Button>
    </>
  );
}

function refusedMessage(error: ApprovalRefused): MessageId {
  if (error.reason === 'fingerprint') return 'deviceApproval.fingerprintRefused';
  if (error.reason === 'keys') return 'deviceApproval.keysRefused';
  return 'deviceApproval.refused';
}

/** How the person answers the account's second step on this screen. */
export interface SecondStepHandlers {
  pending: boolean;
  error?: Described | undefined;
  onCode: (code: string, kind: StepCode) => void;
  onSendMail: () => Promise<void>;
  onSecurityKey: () => void;
  onOver: (over: Described) => void;
}

/** The second step ended without tokens, with the words that say why. */
class SecondStepOver extends Error {
  constructor(readonly described: Described) {
    super('the second step is over');
    this.name = 'SecondStepOver';
  }
}

/** What the screen shows for a progress or an ending. Takes no router or network. */
export function DeviceApprovalView({
  email,
  progress,
  ended,
  onCancel,
  onRetry,
  onCompare,
  secondStep,
  onKit,
  next,
}: {
  email: string;
  progress: ApprovalProgress;
  ended?: Ended | undefined;
  onCancel: () => void;
  onRetry: () => void;
  /** The person's answer to the fingerprint comparison: `true` when the two were the same. */
  onCompare?: ((matches: boolean) => void) | undefined;
  secondStep?: SecondStepHandlers | undefined;
  /** Opens the vault with a Recovery Kit instead; given once the person is signed in, vault shut. */
  onKit?: (() => void) | undefined;
  /** The page the person was headed for, kept when they go back to sign in. */
  next?: string | undefined;
}) {
  const t = useT();
  let failure: MessageId | undefined;
  let values: Described['values'];
  if (ended?.status === 'denied') failure = 'deviceApproval.denied';
  else if (ended?.status === 'expired') failure = 'deviceApproval.expired';
  else if (ended?.status === 'cancelled') failure = 'deviceApproval.cancelled';
  else if (ended?.status === 'failed') {
    const described: Described =
      ended.error instanceof ApprovalRefused
        ? { id: refusedMessage(ended.error) }
        : ended.error instanceof SecondStepOver
          ? ended.error.described
          : describeError(ended.error);
    failure = described.id === 'error.generic' ? 'deviceApproval.failed' : described.id;
    values = described.values;
  }
  return (
    <AuthPage>
      <div>
        <h1>{t('deviceApproval.title')}</h1>
        <p className="lede">{t('deviceApproval.lede', { email })}</p>
      </div>
      {ended ? (
        <>
          <Notice tone={ended.status === 'cancelled' ? 'info' : 'error'} live>
            <p>{t(failure ?? 'deviceApproval.failed', values)}</p>
          </Notice>
          <Button variant="primary" size="large" block onPress={onRetry}>
            {t('deviceApproval.retry')}
          </Button>
          <Link to="/sign-in" search={{ next }} className="hint">
            {t('deviceApproval.back')}
          </Link>
        </>
      ) : progress.step === 'waiting' ? (
        <>
          <div className="stack">
            <p className="lbl" id="approval-phrase-label">
              {t('deviceApproval.phrase')}
            </p>
            <p
              className="mono phrase"
              aria-labelledby="approval-phrase-label"
              style={{ fontSize: '1.5rem', letterSpacing: '0.02em' }}
            >
              {progress.phrase}
            </p>
            <p className="hint">{t('deviceApproval.phrase.hint')}</p>
          </div>
          <p role="status">
            {t('deviceApproval.waiting', {
              time: new Date(progress.expiresAt).toLocaleTimeString(),
            })}
          </p>
          <Button block onPress={onCancel}>
            {t('deviceApproval.cancel')}
          </Button>
        </>
      ) : progress.step === 'second-step' && secondStep ? (
        <>
          <SecondStep
            methods={progress.methods}
            source="password"
            pending={secondStep.pending}
            error={secondStep.error}
            onCode={secondStep.onCode}
            onSendMail={secondStep.onSendMail}
            onSecurityKey={secondStep.onSecurityKey}
            onOver={secondStep.onOver}
          />
          <Button block onPress={onCancel}>
            {t('deviceApproval.cancel')}
          </Button>
        </>
      ) : progress.step === 'compare' ? (
        <FingerprintCompare key={progress.fingerprint} fingerprint={progress.fingerprint} onCompare={onCompare} />
      ) : (
        <p role="status">
          {t(progress.step === 'requesting' ? 'deviceApproval.requesting' : 'deviceApproval.signingIn')}
        </p>
      )}
      {onKit && (ended || progress.step === 'waiting') ? (
        <div className="stack">
          <h2 className="hint">{t('unlock.other')}</h2>
          <Way icon="key" title={t('unlock.kit')} hint={t('unlock.kitHint')} onPress={onKit} />
        </div>
      ) : null}
    </AuthPage>
  );
}

/** What the screen supplies itself: the person's answers, to the second step and the comparison. */
type ScreenDeps = Omit<DeviceApprovalDeps, 'confirmFingerprint' | 'secondStep' | 'api'> & {
  api: DeviceApprovalDeps['api'] & StepApi;
  securityKey: SecurityKeyStepApi;
};

/** The second step the flow is waiting on. */
interface Waiting {
  challenge: string;
  /** Aborted once the person gave up on the request. */
  signal: AbortSignal;
  resolve: (tokens: TokenResponse | undefined) => void;
  reject: (error: unknown) => void;
}

const realDeps: ScreenDeps = {
  approval: createNewDeviceApi(api),
  api,
  crypto: vaultCrypto,
  session,
  device: thisDevice,
  securityKey: createSecurityKeyStepApi(api),
  discard: discardSignIn,
};

export default function DeviceApproval({ deps = realDeps }: { deps?: ScreenDeps }) {
  const router = useRouter();
  const navigate = useNavigate();
  // Single sign-on, or a passkey that opens nothing, has already said who this is: a kit will do.
  const signedIn = useSessionState(session).status === 'locked';
  const { email = '', next } = route.useSearch();
  const [progress, setProgress] = useState<ApprovalProgress>({ step: 'requesting' });
  const [ended, setEnded] = useState<Ended | undefined>();
  const [attempt, setAttempt] = useState(0);
  const controller = useRef<AbortController | undefined>(undefined);
  // Resolves the comparison the flow is waiting on; nothing waits for it outside the compare step.
  const answer = useRef<((matches: boolean) => void) | undefined>(undefined);
  const waiting = useRef<Waiting | undefined>(undefined);
  const [stepPending, setStepPending] = useState(false);
  const [stepError, setStepError] = useState<Described | undefined>();
  const stable = useMemo<DeviceApprovalDeps>(
    () => ({
      ...deps,
      confirmFingerprint: (_fingerprint, signal) =>
        new Promise<boolean>((resolve) => {
          if (signal.aborted) {
            resolve(false);
            return;
          }
          answer.current = resolve;
          signal.addEventListener('abort', () => resolve(false), { once: true });
        }),
      secondStep: (challenge, signal) =>
        new Promise<TokenResponse | undefined>((resolve, reject) => {
          if (signal.aborted) {
            resolve(undefined);
            return;
          }
          setStepError(undefined);
          waiting.current = { challenge, signal, resolve, reject };
          signal.addEventListener('abort', () => resolve(undefined), { once: true });
        }),
    }),
    [deps],
  );
  const compare = useCallback((matches: boolean) => {
    const resolve = answer.current;
    answer.current = undefined;
    resolve?.(matches);
  }, []);

  // One try at the second step. A wrong code leaves it open; a step that is over ends the request.
  function tryStep(attempt: (challenge: string) => Promise<TokenResponse>) {
    const current = waiting.current;
    if (!current) return;
    setStepPending(true);
    setStepError(undefined);
    attempt(current.challenge)
      .then((tokens) => answerSecondStep(current, tokens, deps.discard))
      .catch((caught: unknown) => {
        const described = describeSignInError(caught);
        if (secondStepIsOver(caught, described)) current.reject(new SecondStepOver(described));
        else setStepError(described);
      })
      .finally(() => setStepPending(false));
  }
  const secondStep: SecondStepHandlers = {
    pending: stepPending,
    error: stepError,
    onCode: (code, kind) => tryStep((challenge) => answerStep(deps.api, challenge, code, kind)),
    onSendMail: async () => {
      const current = waiting.current;
      if (current) await deps.api.sendEmailStep?.({ challenge: current.challenge });
    },
    onSecurityKey: () =>
      tryStep(async (challenge) => {
        const credential = await assertWithPasskey(await deps.securityKey.options(challenge));
        return deps.securityKey.verify({ challenge, credential }).catch((error: unknown) => {
          const rejected = isApiError(error) && error.status === 401 && !isDeviceProofRefusal(error);
          throw rejected ? new SecurityKeyRejectedError() : error;
        });
      }),
    onOver: (over) => waiting.current?.reject(new SecondStepOver(over)),
  };

  useEffect(() => {
    const abort = new AbortController();
    controller.current = abort;
    setEnded(undefined);
    setProgress({ step: 'requesting' });
    void signInWithAnotherDevice(stable, email, setProgress, abort.signal).then((outcome) => {
      if (outcome.status === 'signed-in') void afterSignIn(router, outcome, next);
      // Leaving the screen aborts the request; only a person's own cancel is worth saying.
      else if (!abort.signal.aborted || outcome.status === 'cancelled') setEnded(outcome);
    });
    return () => abort.abort();
  }, [stable, email, next, router, attempt]);

  const cancel = useCallback(() => controller.current?.abort(), []);
  return (
    <DeviceApprovalView
      email={email}
      progress={progress}
      ended={ended}
      onCancel={cancel}
      onRetry={() => setAttempt((n) => n + 1)}
      onCompare={compare}
      secondStep={secondStep}
      onKit={signedIn ? () => void navigate({ to: '/unlock', search: { next, kit: true } }) : undefined}
      next={next}
    />
  );
}
