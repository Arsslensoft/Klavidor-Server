// Comparing the fingerprint of the person who named you for emergency access: while they can still
// be reached (the row of their grant), or when their vault is opened.
import { useCallback, useState } from 'react';
import type { GrantViewDto } from '@/api/emergency';
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { CompareGroups } from '@/ui/CompareGroups';
import { Notice } from '@/ui/Notice';
import {
  type GrantorKey,
  type GrantorKeyCrypto,
  comparedFingerprint,
  grantorKey,
  rememberFingerprint,
} from './grantorKey';

export function CompareGrantor({
  name,
  fingerprint,
  onMatched,
}: {
  name: string;
  fingerprint: string;
  onMatched: (fingerprint: string) => void;
}) {
  const t = useT();
  const matched = useCallback(
    (value: string) => {
      if (value !== '') onMatched(value);
    },
    [onMatched],
  );
  return (
    <CompareGroups
      key={fingerprint}
      fingerprint={fingerprint}
      onMatch={matched}
      label={t('emergency.fingerprint.label', { name })}
      prompt={t('emergency.fingerprint.prompt', { name })}
      wrong={t('emergency.fingerprint.wrong', { name })}
    />
  );
}

/** Under the row of a person who named you, from the time you accept. */
export function GrantorFingerprint({
  view,
  accountId,
  crypto,
}: {
  view: GrantViewDto;
  accountId: string | null;
  crypto: GrantorKeyCrypto;
}) {
  const t = useT();
  const grantorId = view.grant.grantorId;
  const name = view.grantorEmail ?? grantorId;
  const [shown, setShown] = useState<GrantorKey | 'closed' | 'working' | 'failed'>('closed');
  const [compared, setCompared] = useState(() => comparedFingerprint(accountId, grantorId));

  const onMatched = useCallback(
    (fingerprint: string) => {
      rememberFingerprint(accountId, grantorId, fingerprint);
      setCompared(fingerprint);
      setShown('closed');
    },
    [accountId, grantorId],
  );

  if (!view.grantorKeys) return null;
  const check = async () => {
    setShown('working');
    setShown((await grantorKey(view.grantorKeys, grantorId, crypto)) ?? 'failed');
  };
  return (
    <div className="panel-body">
      {compared !== null ? <p className="hint">{t('emergency.fingerprint.compared', { name })}</p> : null}
      {shown === 'closed' || shown === 'working' ? (
        <Button
          size="small"
          isDisabled={shown === 'working'}
          aria-label={t('emergency.fingerprint.checkFor', { name })}
          onPress={() => void check()}
        >
          {t('emergency.fingerprint.check')}
        </Button>
      ) : shown === 'failed' ? (
        <Notice tone="error" live>
          <p>{t('emergency.fingerprint.unavailable', { name })}</p>
        </Notice>
      ) : (
        <CompareGrantor name={name} fingerprint={shown.fingerprint} onMatched={onMatched} />
      )}
    </div>
  );
}
