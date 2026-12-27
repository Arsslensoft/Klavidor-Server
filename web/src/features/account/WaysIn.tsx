// The ways into the account the Security page can list and change: the single sign-on identities
// linked to it or removed from it, and the web vault's own switch when it is off. Each shows only where the server has
// it, and a change takes a fresh proof.
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { type ReactNode, useState } from 'react';
import { createProfileApi } from '@/api/profile';
import { createSignInLinksApi, type RemovedSignInLinkDto, type SignInLinkDto } from '@/api/signInLinks';
import { isApiError } from '@/api/errors';
import { api, configQuery } from '@/app/services';
import { mediumDate } from '@/features/vault/kinds';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { type Described, describeAccountError } from './errors';
import { ProofInput, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';
import { useApprovalProof } from './useApprovalProof';
import { useRun } from './useRun';

const linksApi = createSignInLinksApi(api);
const profileApi = createProfileApi(api);

export function describeLinkError(error: unknown): Described {
  if (isApiError(error, 'last-way-in')) return { id: 'security.signInLinks.lastWayIn' };
  return describeAccountError(error);
}

/**
 * A button that changes a way in once a fresh proof is given. Where the account has nothing to
 * prove with, `run` goes straight to the server, which then wants a recent sign-in.
 */
function Proved({
  label,
  warning,
  danger,
  onRun,
}: {
  label: string;
  warning: ReactNode;
  danger?: boolean;
  onRun: (proof?: UiProof) => Promise<void>;
}) {
  const t = useT();
  const { run, pending, error } = useRun(describeLinkError);
  const proofs = useApprovalProof(run);
  const [open, setOpen] = useState(false);
  const [given, setGiven] = useState<UiProof>('');
  const proof = proofs.approval;
  const blank = proof !== undefined && proofBlank(given);

  async function apply() {
    const done = await run(async () => {
      await onRun(proof === undefined ? undefined : proofValue(given));
      return true;
    });
    setGiven(done ? '' : keepAfterFailure);
    if (done) setOpen(false);
  }

  if (!open) {
    return (
      <Button
        size="small"
        variant={danger ? 'danger' : undefined}
        onPress={() => {
          setGiven('');
          setOpen(true);
          proof?.onAsk();
        }}
      >
        {label}
      </Button>
    );
  }
  return (
    <form
      className="panel-body"
      onSubmit={(event) => {
        event.preventDefault();
        if (!pending && !blank) void apply();
      }}
    >
      <p className="hint">{warning}</p>
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      {proof ? (
        <>
          <ProofHint sent="security.kit.proofSent" password={proof.password} />
          <ProofInput
            value={given}
            onChange={setGiven}
            keyProof={proof.keyProof}
            keyOnly={proof.keyOnly}
            masterPassword={proof.password}
            busy={pending}
          />
        </>
      ) : null}
      <div className="actions">
        <Button type="submit" variant={danger ? 'danger' : 'primary'} isDisabled={pending || blank}>
          {label}
        </Button>
        {proof && !proof.keyOnly ? <ProofAgain busy={pending} onPress={proof.onAsk} /> : null}
        <Button isDisabled={pending} onPress={() => setOpen(false)}>
          {t('action.cancel')}
        </Button>
      </div>
    </form>
  );
}

function SignInLinks({ links, removed }: { links: SignInLinkDto[]; removed: RemovedSignInLinkDto[] }) {
  const t = useT();
  const queryClient = useQueryClient();
  const run = useRun(describeLinkError).run;
  const { wire } = useApprovalProof(run);
  return (
    <section className="card" aria-labelledby="h-links">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-links">{t('security.signInLinks.title')}</h2>
          <p className="hint">{t('security.signInLinks.lede')}</p>
        </div>
      </div>
      {links.map((link) => (
        <div className="row" key={link.id}>
          <div className="grow">
            <div>{t('security.signInLinks.who', { email: link.email, provider: link.provider })}</div>
            <div className="hint">
              {t('security.signInLinks.linked', { when: mediumDate(new Date(link.linkedAt)) })}{' '}
              {link.lastSignInAt
                ? t('security.signInLinks.lastUsed', { when: mediumDate(new Date(link.lastSignInAt)) })
                : t('security.signInLinks.neverUsed')}
            </div>
            <Proved
              danger
              label={t('security.signInLinks.remove')}
              warning={t('security.signInLinks.removeBody', { provider: link.provider })}
              onRun={async (proof) => {
                await linksApi.remove(link.id, proof === undefined ? undefined : await wire(proof));
                await queryClient.invalidateQueries({ queryKey: ['security', 'sign-in-links'] });
              }}
            />
          </div>
        </div>
      ))}
      {removed.map((link) => (
        <div className="row" key={link.id}>
          <div className="grow">
            <div>{t('security.signInLinks.who', { email: link.email, provider: link.provider })}</div>
            <div className="hint">
              {link.removedAt
                ? t('security.signInLinks.removedOn', { when: mediumDate(new Date(link.removedAt)) })
                : t('security.signInLinks.removed')}
            </div>
            <Proved
              label={t('security.signInLinks.allow')}
              warning={t('security.signInLinks.allowBody', { provider: link.provider })}
              onRun={async (proof) => {
                await linksApi.allow(link.id, proof === undefined ? undefined : await wire(proof));
                await queryClient.invalidateQueries({ queryKey: ['security', 'sign-in-links'] });
              }}
            />
          </div>
        </div>
      ))}
    </section>
  );
}

function WebVaultOff() {
  const t = useT();
  const queryClient = useQueryClient();
  const run = useRun(describeLinkError).run;
  const { wire } = useApprovalProof(run);
  return (
    <section className="card" aria-labelledby="h-web-vault">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-web-vault">{t('security.webVault.title')}</h2>
          <p className="hint">{t('security.webVault.offHint')}</p>
        </div>
        <span className="tag off">{t('security.off')}</span>
      </div>
      <div className="row">
        <div className="grow">
          <Proved
            label={t('security.webVault.turnOn')}
            warning={t('security.webVault.turnOnBody')}
            onRun={async (proof) => {
              await profileApi.setSignInChoices({
                allowWebVault: true,
                ...(proof === undefined ? {} : { proof: await wire(proof) }),
              });
              await queryClient.invalidateQueries({ queryKey: ['profile'] });
            }}
          />
        </div>
      </div>
    </section>
  );
}

/** The cards for what this account can have here; nothing where there is nothing to show. */
export function WaysIn() {
  const t = useT();
  const config = useQuery(configQuery);
  const takesProof = config.data?.features?.includes('approval-proof') === true;
  const profile = useQuery({ queryKey: ['profile'], queryFn: () => profileApi.get(), staleTime: 60_000 });
  const links = useQuery({
    queryKey: ['security', 'sign-in-links'],
    queryFn: () => linksApi.list(),
    enabled: takesProof,
    retry: false,
  });
  const list = links.data?.links ?? [];
  const removed = links.data?.removed ?? [];
  return (
    <>
      {takesProof && profile.data?.allowWebVault === false ? <WebVaultOff /> : null}
      {list.length > 0 || removed.length > 0 ? <SignInLinks links={list} removed={removed} /> : null}
      {links.isError && !isApiError(links.error, 'not-found') ? (
        <Notice tone="error" live>
          <p>{t('security.signInLinks.loadFailed')}</p>
        </Notice>
      ) : null}
    </>
  );
}
