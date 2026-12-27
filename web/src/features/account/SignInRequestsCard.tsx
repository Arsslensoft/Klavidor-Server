// The switch for sign-in requests: whether a new device may ask one that is signed in to approve it.
// Off is free; back on takes a fresh proof.
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { createProfileApi } from '@/api/profile';
import { api, configQuery } from '@/app/services';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import type { ApprovalProof } from './ApprovalCard';
import { describeAccountError } from './errors';
import { ProofInput, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';
import { useRun } from './useRun';
import { useWireProof } from './useWireProof';

const profileApi = createProfileApi(api);

export function SignInRequestsCard({ proof }: { proof?: ApprovalProof | undefined }) {
  const t = useT();
  const queryClient = useQueryClient();
  const config = useQuery(configQuery);
  const profile = useQuery({ queryKey: ['profile'], queryFn: () => profileApi.get(), staleTime: 60_000 });
  const { run, pending, error } = useRun(describeAccountError);
  const wire = useWireProof();
  const [proving, setProving] = useState(false);
  const [given, setGiven] = useState<UiProof>('');
  const allowed = profile.data?.allowDeviceRequests;
  // A server that has no such switch says nothing of it.
  if (config.data?.features?.includes('approval-proof') !== true || allowed === undefined) return null;

  async function set(allowDeviceRequests: boolean, withProof?: UiProof): Promise<boolean> {
    const done = await run(async () => {
      await profileApi.setSignInChoices({
        allowDeviceRequests,
        ...(withProof === undefined ? {} : { proof: await wire(withProof) }),
      });
      return true;
    });
    await queryClient.invalidateQueries({ queryKey: ['profile'] });
    return done === true;
  }

  return (
    <section className="card" aria-labelledby="h-requests">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-requests">{t('devices.requests.title')}</h2>
          <p className="hint">{t('devices.requests.hint')}</p>
        </div>
        <span className={allowed ? 'tag ok' : 'tag off'}>{allowed ? t('security.on') : t('security.off')}</span>
        {allowed ? (
          <Button size="small" isDisabled={pending} onPress={() => void set(false)}>
            {t('devices.requests.turnOff')}
          </Button>
        ) : null}
        {!allowed && !proving ? (
          <Button
            size="small"
            isDisabled={pending}
            onPress={() => {
              if (!proof) {
                void set(true);
                return;
              }
              setGiven('');
              setProving(true);
              proof.onAsk();
            }}
          >
            {t('devices.requests.turnOn')}
          </Button>
        ) : null}
      </div>
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      {!allowed && proving && proof ? (
        <form
          className="panel-body"
          onSubmit={(event) => {
            event.preventDefault();
            if (pending || proofBlank(given)) return;
            void set(true, proofValue(given)).then((done) => {
              if (done) setProving(false);
              setGiven(done ? '' : keepAfterFailure);
            });
          }}
        >
          <ProofHint sent="security.kit.proofSent" password={proof.password} />
          <ProofInput
            value={given}
            onChange={setGiven}
            keyProof={proof.keyProof}
            keyOnly={proof.keyOnly}
            masterPassword={proof.password}
            busy={pending}
          />
          <div className="actions">
            <Button type="submit" variant="primary" isDisabled={pending || proofBlank(given)}>
              {t('devices.requests.turnOn')}
            </Button>
            {proof.keyOnly ? null : <ProofAgain busy={pending} onPress={proof.onAsk} />}
            <Button isDisabled={pending} onPress={() => setProving(false)}>
              {t('action.cancel')}
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}
