import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { createOwnerSigningApi } from '@/api/ownerSigning';
import { api } from '@/app/services';
import { rememberSignedOnly, signedOnlyOf } from '@/features/vault/signedOnly';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { requireSignedOnly } from '../account/signedWritesModel';
import { useRun } from '../account/useRun';
import { describeSignedWritesError } from '../account/useSignedWrites';

const owners = createOwnerSigningApi(api);

/**
 * Signed changes only for one space, offered to its owners and admins: what is unsigned is written
 * again first, and only then is the server asked (docs/crypto.md, "The signed-only flag").
 */
export function SpaceSignedWrites({ spaceId }: { spaceId: string }) {
  const t = useT();
  const owner = `space:${spaceId}`;
  const queryClient = useQueryClient();
  const [asking, setAsking] = useState(false);
  const queryKey = ['security', 'signed-writes', owner];
  const state = useQuery({ queryKey, queryFn: () => signedOnlyOf(owner, owners.required), retry: false });
  const { run, pending, error } = useRun(describeSignedWritesError);
  // A server that doesn't say offers nothing.
  if (state.data === undefined) return null;
  const turnOn = async () => {
    await run(async () => {
      const { unsignedItems } = await import('@/features/vault/hooks');
      await requireSignedOnly(owners, owner, unsignedItems);
      rememberSignedOnly(owner);
    });
    await queryClient.invalidateQueries({ queryKey });
  };
  return (
    <section className="card" aria-labelledby="h-space-signed">
      <div className="card-head">
        <div className="grow">
          <h2 id="h-space-signed">{t('security.signed.title')}</h2>
          <p className="hint">{t('space.signed.hint')}</p>
        </div>
        <span className={state.data ? 'tag ok' : 'tag off'}>{state.data ? t('security.on') : t('security.off')}</span>
        {state.data ? null : (
          <Button size="small" isDisabled={pending} onPress={() => setAsking(true)}>
            {t('security.signed.turnOn')}
          </Button>
        )}
      </div>
      {state.data ? null : <p className="hint">{t('space.signed.warnOn')}</p>}
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      <ConfirmDialog
        isOpen={asking}
        onOpenChange={setAsking}
        title={t('space.signed.confirm')}
        confirmLabel={t('security.signed.turnOn')}
        onConfirm={() => {
          setAsking(false);
          void turnOn();
        }}
      >
        <p>{t('space.signed.warnOn')}</p>
      </ConfirmDialog>
    </section>
  );
}
