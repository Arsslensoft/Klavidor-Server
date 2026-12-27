// What the vault shows where its keys are not the ones this browser saw (local/gate.ts): nothing of
// it, until the person has chosen. And what a browser that saw none yet says about the ones it has.
import { useNavigate, useRouter } from '@tanstack/react-router';
import { useState, useSyncExternalStore } from 'react';
import { useT } from '@/i18n';
import {
  checkKeys,
  dismissFirstKeys,
  firstKeys,
  type KeyMark,
  keysStanding,
  type KeysStanding,
  subscribeKeys,
  acceptOlderKeys,
} from '@/local/gate';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { TechnicalDetails } from '@/ui/TechnicalDetails';
import { lockVault, signOut } from './actions';

export const useKeysStanding = () => useSyncExternalStore(subscribeKeys, keysStanding);

function KeyFacts({ title, keys }: { title: string; keys: KeyMark }) {
  const t = useT();
  return (
    <>
      <dt>{title}</dt>
      <dd>{t('keys.tech.version', { version: keys.version })}</dd>
      {keys.id ? (
        <>
          <dt>{t('keys.tech.fingerprint')}</dt>
          <dd className="fp">{keys.id}</dd>
        </>
      ) : null}
    </>
  );
}

/** In place of the whole vault while the keys are in question. */
export function KeysInQuestion({ standing }: { standing: Exclude<KeysStanding, { state: 'clear' | 'checking' }> }) {
  const t = useT();
  const navigate = useNavigate();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const run = (step: () => Promise<unknown>) => {
    setBusy(true);
    void step().finally(() => setBusy(false));
  };
  const lock = () => {
    const next = router.state.location.href;
    void lockVault().then(() => navigate({ to: '/unlock', search: { next } }));
  };
  const leave = () => void signOut().then(() => navigate({ to: '/sign-in' }));
  const back = standing.state === 'back';
  return (
    <main className="page stack" aria-labelledby="h-keys">
      <h1 id="h-keys">{t(back ? 'keys.back.title' : 'keys.unchecked.title')}</h1>
      <Notice tone="warn" live>
        {t(back ? 'keys.back.body' : 'keys.unchecked.body')}
      </Notice>
      {back ? <p>{t('keys.back.ask')}</p> : null}
      <div className="actions">
        {back ? null : (
          <Button variant="primary" isDisabled={busy} onPress={() => run(() => checkKeys(standing.account))}>
            {t('action.retry')}
          </Button>
        )}
        <Button variant={back ? 'primary' : 'default'} onPress={lock}>
          {t('action.lock')}
        </Button>
        <Button onPress={leave}>{t('action.signOut')}</Button>
      </div>
      {back ? (
        <>
          <p className="hint">{t('keys.back.olderHint')}</p>
          <div className="actions">
            <Button variant="danger" isDisabled={busy} onPress={() => run(acceptOlderKeys)}>
              {t('keys.back.older')}
            </Button>
          </div>
          <TechnicalDetails>
            <dl>
              <KeyFacts title={t('keys.tech.seen')} keys={standing.seen} />
              <KeyFacts title={t('keys.tech.served')} keys={standing.held} />
            </dl>
          </TechnicalDetails>
        </>
      ) : null}
    </main>
  );
}

/** Once, at the first sign-in of a browser: which keys it took as the account's. */
export function FirstKeysNotice({ account }: { account: string | null | undefined }) {
  const t = useT();
  const first = useSyncExternalStore(subscribeKeys, firstKeys);
  if (!first || first.account !== account) return null;
  return (
    <Notice>
      <p>{t('keys.first.body')}</p>
      <TechnicalDetails>
        <dl>
          <KeyFacts title={t('keys.first.keys')} keys={first} />
        </dl>
      </TechnicalDetails>
      <div className="actions">
        <Button size="small" onPress={dismissFirstKeys}>
          {t('keys.first.close')}
        </Button>
      </div>
    </Notice>
  );
}
